/*
 * Copyright 2024. IT-Systemhaus der Bundesagentur fuer Arbeit
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package de.ba.oiam.keycloak.bundid;

import com.google.auto.service.AutoService;
import de.ba.oiam.keycloak.bundid.extension.model.AuthenticationRequest;
import de.ba.oiam.keycloak.bundid.extension.model.AuthnMethodEnabled;
import de.ba.oiam.keycloak.bundid.extension.model.AuthnMethods;
import de.ba.oiam.keycloak.bundid.extension.model.DisplayInformation;
import de.ba.oiam.keycloak.bundid.extension.model.DisplayInformationValue;
import de.ba.oiam.keycloak.bundid.extension.model.DisplayInformationVersion;
import jakarta.ws.rs.WebApplicationException;
import jakarta.ws.rs.core.PathSegment;
import jakarta.ws.rs.core.Response;
import java.net.URI;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.function.BiConsumer;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import org.jboss.logging.Logger;
import org.keycloak.Config.Scope;
import org.keycloak.authentication.authenticators.util.AcrStore;
import org.keycloak.broker.provider.IdentityProviderMapper;
import org.keycloak.dom.saml.v2.protocol.AuthnContextComparisonType;
import org.keycloak.dom.saml.v2.protocol.AuthnRequestType;
import org.keycloak.dom.saml.v2.protocol.RequestedAuthnContextType;
import org.keycloak.dom.saml.v2.protocol.StatusCodeType;
import org.keycloak.dom.saml.v2.protocol.StatusResponseType;
import org.keycloak.dom.saml.v2.protocol.StatusType;
import org.keycloak.events.Details;
import org.keycloak.events.Errors;
import org.keycloak.events.EventBuilder;
import org.keycloak.events.EventType;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.protocol.saml.preprocessor.SamlAuthenticationPreprocessor;
import org.keycloak.services.ErrorPage;
import org.keycloak.services.messages.Messages;
import org.keycloak.sessions.AuthenticationSessionModel;
import org.keycloak.utils.KeycloakSessionUtil;
import org.keycloak.utils.StringUtil;

@AutoService(SamlAuthenticationPreprocessor.class)
public class SamlAuthenticationPreprocessorImpl implements SamlAuthenticationPreprocessor {
    // TODO: Hack to get idp name, should be provided instead...
    private static final Pattern IDP_NAME_PATTERN = Pattern.compile(".*/broker/(.+)/endpoint.*");
    private static final String BROKER_PATH_SEGMENT = "broker";
    private static final String ENDPOINT_PATH_SEGMENT = "endpoint";
    private static final String ACTIVE_FOR_IDP_PROPERTY = "activeForIdp";
    private static final String ONLINE_SERVICE_ID = "onlineServiceId";
    private static final String ORGANIZATION_DISPLAY_NAME = "organizationDisplayName";
    private static final String MINIMUM_STORK_LEVEL = "minimumStorkLevel";
    private static final String ENABLED_AUTHN_METHODS = "enabledAuthnMethods";
    private static final String DISABLED_AUTHN_METHODS = "disabledAuthnMethods";
    private static final URI SUCCESS_STATUS = URI.create("urn:oasis:names:tc:SAML:2.0:status:Success");

    public static final String ID = "bundid-protocol";
    private static final Logger LOG = Logger.getLogger(SamlAuthenticationPreprocessorImpl.class);
    private static final String LIST_TAKES_PRECEDENCE =
            "Authn method '%s' is listed in both '%s' and '%s' – the enabled list takes precedence.";
    private static final String UNKNOWN_AUTHN_METHODS_IGNORED =
            "Unknown authn method '%s' in config property '%s' – will be ignored. Known values: %s";
    private static final String DUPLICATE_ENTRY_WILL_BE_IGNORED =
            "Duplicate authn method '%s' in config property '%s' – duplicate entry will be ignored.";

    private KeycloakSessionFactory sessionFactory;
    private String activeForIdp = "bundid";
    private String onlineServiceId = "";
    private String organizationDisplayName = "";

    private Integer minimumStorkLevel = null;
    private Set<String> enabledAuthnMethods = Collections.emptySet();
    private Set<String> disabledAuthnMethods = Collections.emptySet();

    public SamlAuthenticationPreprocessorImpl() {}

    @Override
    public void close() {}

    // Create is never actually called since Keycloak is using a shortcut here...
    @Override
    public SamlAuthenticationPreprocessor create(KeycloakSession session) {
        return this;
    }

    @Override
    public void init(Scope config) {
        activeForIdp = config.get(ACTIVE_FOR_IDP_PROPERTY, "bundid");
        onlineServiceId = config.get(ONLINE_SERVICE_ID);
        organizationDisplayName = config.get(ORGANIZATION_DISPLAY_NAME);
        minimumStorkLevel = config.getInt(MINIMUM_STORK_LEVEL);
        enabledAuthnMethods = parseMethodList(config, ENABLED_AUTHN_METHODS);
        disabledAuthnMethods = parseMethodList(config, DISABLED_AUTHN_METHODS);
        warnOnOverlap(enabledAuthnMethods, disabledAuthnMethods);
    }

    @Override
    public void postInit(KeycloakSessionFactory factory) {
        this.sessionFactory = factory;
    }

    @Override
    public String getId() {
        return ID;
    }

    @Override
    public AuthnRequestType beforeSendingLoginRequest(
            AuthnRequestType authnRequest, AuthenticationSessionModel authSession) {
        Matcher idpNameMatcher = IDP_NAME_PATTERN.matcher(
                authnRequest.getAssertionConsumerServiceURL().getPath());
        if (!idpNameMatcher.matches()) {
            LOG.warnf(
                    "Cannot find IDP name from consumer service URL '%s'. Preprocessor is skipped.",
                    authnRequest.getAssertionConsumerServiceURL().toString());
            return authnRequest;
        }

        String idpName = idpNameMatcher.group(1);
        if (!activeForIdp.equalsIgnoreCase(idpName)) {
            LOG.tracef(
                    "BundID preprocessor only runs for IDP with name '%s'. Got '%s'. Skipping...",
                    activeForIdp, idpName);
            return authnRequest;
        }

        AuthnLevel authnLevel = getAuthnLevel(KeycloakSessionUtil.getKeycloakSession(), authSession);

        if (authnLevel != null) {
            RequestedAuthnContextType requestedAuthnContext = new RequestedAuthnContextType();
            requestedAuthnContext.addAuthnContextClassRef(authnLevel.getFullname());
            requestedAuthnContext.setComparison(AuthnContextComparisonType.MINIMUM);
            authnRequest.setRequestedAuthnContext(requestedAuthnContext);
        }

        authSession.getRealm().getIdentityProviderMappersByAliasStream(idpName).forEach(model -> {
            IdentityProviderMapper idpMapper = (IdentityProviderMapper)
                    sessionFactory.getProviderFactory(IdentityProviderMapper.class, model.getIdentityProviderMapper());
            if (idpMapper instanceof SamlAuthnRequestUpdater updater) {
                updater.updateRequest(model, authnRequest);
            }
        });

        if (!StringUtil.isNullOrEmpty(onlineServiceId)
                || !StringUtil.isNullOrEmpty(organizationDisplayName)
                || hasAnyAuthnMethodConfig()) {
            updateAuthenticationRequest(authnRequest);
        }

        return SamlAuthenticationPreprocessor.super.beforeSendingLoginRequest(authnRequest, authSession);
    }

    /**
     * Checks successful BundID login responses against the level requested in
     * {@link #beforeSendingLoginRequest}. Error responses pass through for Keycloak to handle.
     *
     * <p>A response without a known STORK level is rejected as well. {@link ReachedAuthnLevel} describes where the
     * response states the level.
     *
     * <p>The requested level is derived again from the same authentication session and configuration. It matches the
     * {@code RequestedAuthnContext} that was sent, as long as no {@link SamlAuthnRequestUpdater} changes it.
     *
     * <p>The identity provider alias is read from the decoded path segments of {@code .../broker/<alias>/endpoint}.
     * Keycloak routes the request by the same segments. {@link PathSegment#getPath()} excludes matrix parameters. If the path does not have
     * that form, the identity provider cannot be identified, so this BundID-specific check is skipped.
     */
    @Override
    public StatusResponseType beforeProcessingLoginResponse(
            StatusResponseType statusResponse, AuthenticationSessionModel authSession) {
        if (!isSuccessfulResponse(statusResponse)) {
            return statusResponse;
        }
        KeycloakSession session = KeycloakSessionUtil.getKeycloakSession();
        Optional<String> routedAlias =
                brokerAliasFromPathSegments(session.getContext().getUri().getPathSegments());
        if (routedAlias.isEmpty()) {
            LOG.warnf(
                    "Cannot find the identity provider alias in broker path '%s'. Skipping the BundID level check.",
                    session.getContext().getUri().getPath());
            return statusResponse;
        }
        if (!isActiveFor(routedAlias.get())) {
            return statusResponse;
        }
        String providerAlias = routedAlias.get();

        AuthnLevel requestedLevel = getAuthnLevel(session, authSession);
        Optional<AuthnLevel> reachedLevel = ReachedAuthnLevel.of(statusResponse);
        if (reachedLevel.filter(reached -> reached.satisfies(requestedLevel)).isPresent()) {
            return statusResponse;
        }

        String reason = reachedLevel
                .map(reached -> "BundID reached level '%s', but '%s' was requested"
                        .formatted(reached.getFullname(), requestedLevel.getFullname()))
                .orElseGet(() ->
                        "BundID response states no known AuthnContextClassRef level (values: %s), but '%s' was requested"
                                .formatted(ReachedAuthnLevel.classRefs(statusResponse), requestedLevel.getFullname()));
        LOG.warnf(
                "Rejecting BundID login response in realm '%s' (IdP '%s'): %s",
                authSession.getRealm().getName(), providerAlias, reason);
        new EventBuilder(authSession.getRealm(), session, session.getContext().getConnection())
                .event(EventType.IDENTITY_PROVIDER_LOGIN)
                .client(authSession.getClient())
                .detail(Details.IDENTITY_PROVIDER, providerAlias)
                .detail(Details.REASON, reason)
                .error(Errors.IDENTITY_PROVIDER_LOGIN_FAILURE);
        throw new WebApplicationException(ErrorPage.error(
                session, authSession, Response.Status.FORBIDDEN, Messages.INSUFFICIENT_LEVEL_OF_AUTHENTICATION));
    }

    private static boolean isSuccessfulResponse(StatusResponseType statusResponse) {
        return Optional.ofNullable(statusResponse.getStatus())
                .map(StatusType::getStatusCode)
                .map(StatusCodeType::getValue)
                .filter(SUCCESS_STATUS::equals)
                .isPresent();
    }

    /**
     * @return the segment following {@code broker} if the segment after it is {@code endpoint}
     */
    private static Optional<String> brokerAliasFromPathSegments(List<PathSegment> segments) {
        for (int i = 0; i + 2 < segments.size(); i++) {
            if (BROKER_PATH_SEGMENT.equals(segments.get(i).getPath())
                    && ENDPOINT_PATH_SEGMENT.equals(segments.get(i + 2).getPath())) {
                return Optional.of(segments.get(i + 1).getPath());
            }
        }
        return Optional.empty();
    }

    private boolean isActiveFor(String idpAlias) {
        if (!activeForIdp.equalsIgnoreCase(idpAlias)) {
            LOG.tracef(
                    "BundID preprocessor only runs for IDP with name '%s'. Got '%s'. Skipping...",
                    activeForIdp, idpAlias);
            return false;
        }
        return true;
    }

    private AuthnLevel getAuthnLevel(KeycloakSession session, AuthenticationSessionModel authSession) {
        AcrStore acrStore = new AcrStore(session, authSession);
        int loa = acrStore.getRequestedLevelOfAuthentication(null);

        if (minimumStorkLevel != null) {
            loa = Math.max(loa, minimumStorkLevel);
        }

        return AuthnLevel.fromLoA(loa);
    }

    private void updateAuthenticationRequest(AuthnRequestType authnRequest) {
        AuthenticationRequest extension = AuthenticationRequest.readExisting(authnRequest);
        if (extension == null) {
            extension = new AuthenticationRequest();
        }

        if (!StringUtil.isNullOrEmpty(onlineServiceId) || !StringUtil.isNullOrEmpty(organizationDisplayName)) {
            DisplayInformation displayInformation = new DisplayInformation();
            displayInformation.setVersion(new DisplayInformationVersion());
            if (!StringUtil.isNullOrEmpty(onlineServiceId)) {
                DisplayInformationValue value = new DisplayInformationValue();
                value.setValue(onlineServiceId);
                displayInformation.getVersion().setOnlineServiceId(value);
            }
            if (!StringUtil.isNullOrEmpty(organizationDisplayName)) {
                DisplayInformationValue value = new DisplayInformationValue();
                value.setValue(organizationDisplayName);
                displayInformation.getVersion().setOrganizationDisplayName(value);
            }
            extension.setDisplayInformation(displayInformation);
        }

        if (hasAnyAuthnMethodConfig()) {
            extension.setAuthnMethods(getAuthnMethods());
        }

        extension.addOrUpdate(authnRequest);
    }

    private AuthnMethods getAuthnMethods() {
        var authnMethods = new AuthnMethods();
        for (Method method : Method.values()) {
            if (enabledAuthnMethods.contains(method.key)) {
                method.setter.accept(authnMethods, new AuthnMethodEnabled(true));
            } else if (disabledAuthnMethods.contains(method.key)) {
                method.setter.accept(authnMethods, new AuthnMethodEnabled(false));
            }
        }
        return authnMethods;
    }

    private boolean hasAnyAuthnMethodConfig() {
        return !enabledAuthnMethods.isEmpty() || !disabledAuthnMethods.isEmpty();
    }

    private void warnOnOverlap(Set<String> enabledAuthMethods, Set<String> disabledAuthMethods) {
        enabledAuthMethods.stream()
                .filter(disabledAuthMethods::contains)
                .forEach(duplicateAuthMethod -> LOG.warnf(
                        LIST_TAKES_PRECEDENCE, duplicateAuthMethod, ENABLED_AUTHN_METHODS, DISABLED_AUTHN_METHODS));
    }

    private static final Set<String> KNOWN_METHODS =
            Arrays.stream(Method.values()).map(method -> method.key).collect(Collectors.toUnmodifiableSet());

    private static Set<String> parseMethodList(Scope config, String configKey) {
        String value = config.get(configKey);
        if (value == null || value.isBlank()) {
            return Collections.emptySet();
        }
        return collectValidMethods(value.split(","), configKey);
    }

    private static Set<String> collectValidMethods(String[] authnMethods, String configKey) {
        Set<String> result = new LinkedHashSet<>();
        for (String authnMethod : authnMethods) {
            String trimmedAuthnMethod = authnMethod.trim().toLowerCase();
            if (!trimmedAuthnMethod.isEmpty()) {
                addIfValid(trimmedAuthnMethod, configKey, result);
            }
        }
        return Collections.unmodifiableSet(result);
    }

    private static void addIfValid(String authnMethod, String configKey, Set<String> result) {
        if (!KNOWN_METHODS.contains(authnMethod)) {
            LOG.warnf(UNKNOWN_AUTHN_METHODS_IGNORED, authnMethod, configKey, KNOWN_METHODS);
        } else if (!result.add(authnMethod)) {
            LOG.warnf(DUPLICATE_ENTRY_WILL_BE_IGNORED, authnMethod, configKey);
        }
    }

    private enum Method {
        AUTHEGA("authega", AuthnMethods::setAuthega),
        DIIA("diia", AuthnMethods::setDiia),
        EID("eid", AuthnMethods::setEid),
        EIDAS("eidas", AuthnMethods::setEidas),
        ELSTER("elster", AuthnMethods::setElster),
        FINK("fink", AuthnMethods::setFink),
        BENUTZERNAME("benutzername", AuthnMethods::setBenutzername);

        final String key;
        final BiConsumer<AuthnMethods, AuthnMethodEnabled> setter;

        Method(String key, BiConsumer<AuthnMethods, AuthnMethodEnabled> setter) {
            this.key = key;
            this.setter = setter;
        }
    }
}
