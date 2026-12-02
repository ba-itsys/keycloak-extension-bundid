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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import jakarta.ws.rs.WebApplicationException;
import jakarta.ws.rs.core.PathSegment;
import jakarta.ws.rs.core.Response;
import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.List;
import java.util.stream.Stream;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.keycloak.Config;
import org.keycloak.dom.saml.v2.protocol.ResponseType;
import org.keycloak.dom.saml.v2.protocol.StatusResponseType;
import org.keycloak.events.Details;
import org.keycloak.events.Errors;
import org.keycloak.events.Event;
import org.keycloak.events.EventListenerProvider;
import org.keycloak.events.EventListenerProviderFactory;
import org.keycloak.events.EventType;
import org.keycloak.forms.login.LoginFormsProvider;
import org.keycloak.models.Constants;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.saml.processing.core.parsers.saml.SAMLParser;
import org.keycloak.services.messages.Messages;
import org.keycloak.sessions.AuthenticationSessionModel;
import org.keycloak.tracing.TracingProvider;
import org.keycloak.utils.KeycloakSessionUtil;
import org.mockito.Answers;
import org.mockito.ArgumentCaptor;
import org.mockito.Mockito;

class SamlLoginResponseLevelOfAuthenticationTest {

    private static final String BUNDID_ENDPOINT = "http://localhost:8080/realms/test/broker/bundid/endpoint";
    private static final String BUNDID_ALIAS = "bundid";
    private static final String PASSWORD_CLASS_REF = "urn:oasis:names:tc:SAML:2.0:ac:classes:Password";
    private static final String CAPTURING_LISTENER_ID = "capturing";
    private static final String OTHER_IDP_ALIAS = "other-saml";
    private static final String SUCCESS_STATUS = "urn:oasis:names:tc:SAML:2.0:status:Success";

    private KeycloakSession keycloakSession;
    private KeycloakSession previousSession;
    private LoginFormsProvider forms;
    private Response errorPage;
    private EventListenerProvider eventListener;

    @BeforeEach
    void setUp() {
        keycloakSession = Mockito.mock(KeycloakSession.class, Answers.RETURNS_DEEP_STUBS);
        forms = Mockito.mock(LoginFormsProvider.class, Answers.RETURNS_SELF);
        errorPage = Mockito.mock(Response.class);
        when(errorPage.getStatusInfo()).thenReturn(Response.Status.FORBIDDEN);
        when(forms.createErrorPage(any())).thenReturn(errorPage);
        doReturn(forms).when(keycloakSession).getProvider(LoginFormsProvider.class);
        captureEvents();
        previousSession = KeycloakSessionUtil.setKeycloakSession(keycloakSession);
    }

    @AfterEach
    void tearDown() {
        KeycloakSessionUtil.setKeycloakSession(previousSession);
    }

    @ParameterizedTest
    @CsvSource({
        "1, STORK-QAA-Level-1",
        "1, STORK-QAA-Level-4",
        "3, STORK-QAA-Level-3",
        "3, STORK-QAA-Level-4",
        "4, STORK-QAA-Level-4",
    })
    void acceptsResponseThatReachesTheRequestedLevel(String requestedLoa, String reachedClassRef) throws Exception {
        SamlAuthenticationPreprocessorImpl underTest = createPreprocessor(null);
        routedTo(BUNDID_ALIAS);
        ResponseType response = parseResponse(responseWithAuthnContext(reachedClassRef));

        StatusResponseType result =
                underTest.beforeProcessingLoginResponse(response, authSessionRequesting(requestedLoa));

        assertSame(response, result);
        verify(forms, never()).createErrorPage(any());
        verify(eventListener, never()).onEvent(any(Event.class));
    }

    @ParameterizedTest
    @CsvSource({
        "2, STORK-QAA-Level-1",
        "3, STORK-QAA-Level-2",
        "4, STORK-QAA-Level-3",
    })
    void rejectsResponseBelowTheRequestedLevel(String requestedLoa, String reachedClassRef) throws Exception {
        SamlAuthenticationPreprocessorImpl underTest = createPreprocessor(null);
        routedTo(BUNDID_ALIAS);
        ResponseType response = parseResponse(responseWithAuthnContext(reachedClassRef));
        AuthenticationSessionModel authSession = authSessionRequesting(requestedLoa);

        assertRejectedWithErrorPage(underTest, response, authSession);
    }

    @Test
    void rejectsResponseBelowTheConfiguredMinimumEvenWithoutRequestedLevel() throws Exception {
        SamlAuthenticationPreprocessorImpl underTest = createPreprocessor(3);
        routedTo(BUNDID_ALIAS);
        ResponseType response = parseResponse(responseWithAuthnContext("STORK-QAA-Level-2"));
        AuthenticationSessionModel authSession = authSessionRequesting(null);

        assertRejectedWithErrorPage(underTest, response, authSession);
    }

    @Test
    void acceptsResponseThatReachesTheConfiguredMinimum() throws Exception {
        SamlAuthenticationPreprocessorImpl underTest = createPreprocessor(3);
        routedTo(BUNDID_ALIAS);
        ResponseType response = parseResponse(responseWithAuthnContext("STORK-QAA-Level-3"));

        StatusResponseType result = underTest.beforeProcessingLoginResponse(response, authSessionRequesting("2"));

        assertSame(response, result);
        verify(forms, never()).createErrorPage(any());
        verify(eventListener, never()).onEvent(any(Event.class));
    }

    @ParameterizedTest
    @ValueSource(
            strings = {
                "urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport",
                "STORK-QAA-Level-5",
                "stork-qaa-level-4",
            })
    void rejectsResponseWithUnknownAuthnContextClassRef(String classRef) throws Exception {
        SamlAuthenticationPreprocessorImpl underTest = createPreprocessor(null);
        routedTo(BUNDID_ALIAS);
        ResponseType response = parseResponse(responseWithAuthnContext(classRef));
        AuthenticationSessionModel authSession = authSessionRequesting("1");

        assertRejectedWithErrorPage(underTest, response, authSession);
    }

    // BundID sends the STORK level and a Password AuthnStatement in one assertion
    @ParameterizedTest
    @ValueSource(booleans = {true, false})
    void readsTheStorkLevelNextToAPasswordAuthnStatement(boolean storkStatementFirst) throws Exception {
        SamlAuthenticationPreprocessorImpl underTest = createPreprocessor(null);
        routedTo(BUNDID_ALIAS);
        String stork = authnStatement("STORK-QAA-Level-3");
        String password = authnStatement(PASSWORD_CLASS_REF);
        ResponseType response =
                parseResponse(responseWithStatements(storkStatementFirst ? stork + password : password + stork));

        assertSame(response, underTest.beforeProcessingLoginResponse(response, authSessionRequesting("3")));
        assertRejectedWithErrorPage(underTest, response, authSessionRequesting("4"));
    }

    @Test
    void rejectsResponseWithOnlyAPasswordAuthnStatement() throws Exception {
        SamlAuthenticationPreprocessorImpl underTest = createPreprocessor(null);
        routedTo(BUNDID_ALIAS);
        ResponseType response = parseResponse(responseWithAuthnContext(PASSWORD_CLASS_REF));
        AuthenticationSessionModel authSession = authSessionRequesting("1");

        assertRejectedWithErrorPage(underTest, response, authSession);
    }

    @Test
    void rejectsResponseWithoutAuthnStatement() throws Exception {
        SamlAuthenticationPreprocessorImpl underTest = createPreprocessor(null);
        routedTo(BUNDID_ALIAS);
        ResponseType response = parseResponse(responseWithStatements(""));
        AuthenticationSessionModel authSession = authSessionRequesting("1");

        assertRejectedWithErrorPage(underTest, response, authSession);
    }

    @Test
    void rejectsResponseWithoutAuthnContextClassRef() throws Exception {
        SamlAuthenticationPreprocessorImpl underTest = createPreprocessor(null);
        routedTo(BUNDID_ALIAS);
        ResponseType response = parseResponse(responseWithStatements("""
                <saml2:AuthnStatement AuthnInstant="2026-12-01T10:00:00.000Z">
                  <saml2:AuthnContext>
                    <saml2:AuthenticatingAuthority>https://id.bund.de/idp</saml2:AuthenticatingAuthority>
                  </saml2:AuthnContext>
                </saml2:AuthnStatement>
                """));
        AuthenticationSessionModel authSession = authSessionRequesting("1");

        assertRejectedWithErrorPage(underTest, response, authSession);
    }

    @Test
    void rejectsResponseBelowARequestedLevelAboveTheConfiguredMinimum() throws Exception {
        SamlAuthenticationPreprocessorImpl underTest = createPreprocessor(3);
        routedTo(BUNDID_ALIAS);
        ResponseType response = parseResponse(responseWithAuthnContext("STORK-QAA-Level-3"));
        AuthenticationSessionModel authSession = authSessionRequesting("4");

        assertRejectedWithErrorPage(underTest, response, authSession);
    }

    @Test
    void rejectsSuccessfulResponseWithoutAssertions() throws Exception {
        SamlAuthenticationPreprocessorImpl underTest = createPreprocessor(null);
        routedTo(BUNDID_ALIAS);
        ResponseType response = parseResponse(responseWithStatus(SUCCESS_STATUS));
        AuthenticationSessionModel authSession = authSessionRequesting("1");

        assertRejectedWithErrorPage(underTest, response, authSession);
    }

    @Test
    void passesBundIdErrorResponsesToKeycloak() throws Exception {
        SamlAuthenticationPreprocessorImpl underTest = createPreprocessor(null);
        routedTo(BUNDID_ALIAS);
        ResponseType response = parseResponse(responseWithStatus("urn:oasis:names:tc:SAML:2.0:status:Responder"));

        StatusResponseType result = underTest.beforeProcessingLoginResponse(response, authSessionRequesting("3"));

        assertSame(response, result);
        verify(forms, never()).createErrorPage(any());
        verify(eventListener, never()).onEvent(any(Event.class));
    }

    @Test
    void checksResponsesForTheAliasRegardlessOfCase() throws Exception {
        SamlAuthenticationPreprocessorImpl underTest = createPreprocessor(null);
        routedTo("BundID");
        ResponseType response = parseResponse(responseWithAuthnContext("STORK-QAA-Level-2"));
        AuthenticationSessionModel authSession = authSessionRequesting("3");

        WebApplicationException rejection = assertThrows(
                WebApplicationException.class, () -> underTest.beforeProcessingLoginResponse(response, authSession));

        assertSame(errorPage, rejection.getResponse());
    }

    @ParameterizedTest
    @ValueSource(
            strings = {
                "/realms/test/broker/bundid;x=1/endpoint",
                "/realms/test/broker/bundid/endpoint/clients/app",
                "/realms/broker/broker/bundid/endpoint"
            })
    void checksResponsesOnEveryBundIdEndpointPath(String path) throws Exception {
        SamlAuthenticationPreprocessorImpl underTest = createPreprocessor(null);
        requestOnPath(path);
        ResponseType response = parseResponse(responseWithAuthnContext("STORK-QAA-Level-2"));

        assertRejectedWithErrorPage(underTest, response, authSessionRequesting("3"));
    }

    @Test
    void leavesResponsesUntouchedWhenTheBrokerPathCannotBeRead() throws Exception {
        SamlAuthenticationPreprocessorImpl underTest = createPreprocessor(null);
        requestOnPath("/unexpected/path");
        ResponseType response = parseResponse(responseWithAuthnContext("STORK-QAA-Level-2"));

        StatusResponseType result = underTest.beforeProcessingLoginResponse(response, authSessionRequesting("3"));

        assertSame(response, result);
        verify(forms, never()).createErrorPage(any());
        verify(eventListener, never()).onEvent(any(Event.class));
    }

    @Test
    void takesTheHighestOfSeveralStorkLevels() throws Exception {
        SamlAuthenticationPreprocessorImpl underTest = createPreprocessor(null);
        routedTo(BUNDID_ALIAS);
        ResponseType response = parseResponse(
                responseWithStatements(authnStatement("STORK-QAA-Level-1") + authnStatement("STORK-QAA-Level-4")));

        assertSame(response, underTest.beforeProcessingLoginResponse(response, authSessionRequesting("4")));
    }

    // Keycloak validates only the first assertion, so a level in any further assertion must not count
    @Test
    void ignoresLevelsOfFurtherAssertions() throws Exception {
        SamlAuthenticationPreprocessorImpl underTest = createPreprocessor(null);
        routedTo(BUNDID_ALIAS);
        ResponseType response =
                parseResponse(responseWithAssertions(assertion("assertion-1", authnStatement("STORK-QAA-Level-1"))
                        + assertion("assertion-2", authnStatement("STORK-QAA-Level-4"))));

        assertRejectedWithErrorPage(underTest, response, authSessionRequesting("4"));
    }

    @Test
    void namesTheReceivedClassRefsWhenNoLevelIsKnown() throws Exception {
        SamlAuthenticationPreprocessorImpl underTest = createPreprocessor(null);
        routedTo(BUNDID_ALIAS);
        ResponseType response = parseResponse(responseWithAuthnContext("http://eidas.europa.eu/LoA/substantial"));

        Event event = assertRejectedWithErrorPage(underTest, response, authSessionRequesting("3"));

        assertTrue(event.getDetails().get(Details.REASON).contains("http://eidas.europa.eu/LoA/substantial"));
    }

    @Test
    void leavesResponsesOfOtherIdentityProvidersUntouched() throws Exception {
        SamlAuthenticationPreprocessorImpl underTest = createPreprocessor(4);
        routedTo(OTHER_IDP_ALIAS);
        ResponseType response = parseResponse(responseWithStatements(""));

        StatusResponseType result = underTest.beforeProcessingLoginResponse(response, authSessionRequesting("4"));

        assertSame(response, result);
        verify(forms, never()).createErrorPage(any());
        verify(eventListener, never()).onEvent(any(Event.class));
    }

    /**
     * Lets Keycloak's {@code EventBuilder} run against the mocked session and deliver its events to a global listener.
     */
    private void captureEvents() {
        eventListener = Mockito.mock(EventListenerProvider.class);
        EventListenerProviderFactory listenerFactory = Mockito.mock(EventListenerProviderFactory.class);
        when(listenerFactory.getId()).thenReturn(CAPTURING_LISTENER_ID);
        when(listenerFactory.isGlobal()).thenReturn(true);

        KeycloakSessionFactory sessionFactory = keycloakSession.getKeycloakSessionFactory();
        doReturn(keycloakSession).when(sessionFactory).create();
        when(sessionFactory.getProviderFactoriesStream(EventListenerProvider.class))
                .thenAnswer(invocation -> Stream.of(listenerFactory));
        doReturn(eventListener).when(keycloakSession).getProvider(EventListenerProvider.class, CAPTURING_LISTENER_ID);
        doReturn(Mockito.mock(TracingProvider.class, Answers.RETURNS_DEEP_STUBS))
                .when(keycloakSession)
                .getProvider(TracingProvider.class);
    }

    private SamlAuthenticationPreprocessorImpl createPreprocessor(Integer minimumStorkLevel) {
        Config.Scope config = Mockito.mock(Config.Scope.class);
        when(config.get("activeForIdp", "bundid")).thenReturn("bundid");
        when(config.getInt("minimumStorkLevel")).thenReturn(minimumStorkLevel);
        SamlAuthenticationPreprocessorImpl preprocessor = new SamlAuthenticationPreprocessorImpl();
        preprocessor.init(config);
        return preprocessor;
    }

    private void routedTo(String providerAlias) {
        requestOnPath("/realms/test/broker/" + providerAlias + "/endpoint");
    }

    /**
     * Stubs the decoded path segments the way JAX-RS provides them: matrix parameters are not part of a segment's path.
     */
    private void requestOnPath(String path) {
        List<PathSegment> segments = Arrays.stream(path.split("/"))
                .filter(segment -> !segment.isEmpty())
                .map(segment -> {
                    PathSegment pathSegment = Mockito.mock(PathSegment.class);
                    when(pathSegment.getPath()).thenReturn(segment.split(";")[0]);
                    return pathSegment;
                })
                .toList();
        when(keycloakSession.getContext().getUri().getPathSegments()).thenReturn(segments);
        when(keycloakSession.getContext().getUri().getPath()).thenReturn(path);
    }

    private static AuthenticationSessionModel authSessionRequesting(String requestedLoa) {
        AuthenticationSessionModel authSession =
                Mockito.mock(AuthenticationSessionModel.class, Answers.RETURNS_DEEP_STUBS);
        when(authSession.getClientNote(Constants.REQUESTED_LEVEL_OF_AUTHENTICATION))
                .thenReturn(requestedLoa);
        return authSession;
    }

    private Event assertRejectedWithErrorPage(
            SamlAuthenticationPreprocessorImpl underTest,
            StatusResponseType response,
            AuthenticationSessionModel authSession) {
        WebApplicationException rejection = assertThrows(
                WebApplicationException.class, () -> underTest.beforeProcessingLoginResponse(response, authSession));

        assertSame(errorPage, rejection.getResponse());
        verify(forms).setAuthenticationSession(authSession);
        verify(forms).setError(Messages.INSUFFICIENT_LEVEL_OF_AUTHENTICATION);
        verify(forms).createErrorPage(Response.Status.FORBIDDEN);

        ArgumentCaptor<Event> event = ArgumentCaptor.forClass(Event.class);
        verify(eventListener).onEvent(event.capture());
        assertEquals(EventType.IDENTITY_PROVIDER_LOGIN_ERROR, event.getValue().getType());
        assertEquals(Errors.IDENTITY_PROVIDER_LOGIN_FAILURE, event.getValue().getError());
        assertEquals(BUNDID_ALIAS, event.getValue().getDetails().get(Details.IDENTITY_PROVIDER));
        assertTrue(event.getValue()
                .getDetails()
                .get(Details.REASON)
                .matches(".*, but 'STORK-QAA-Level-[1-4]' was requested"));
        return event.getValue();
    }

    private static ResponseType parseResponse(String xml) throws Exception {
        return (ResponseType)
                SAMLParser.getInstance().parse(new ByteArrayInputStream(xml.getBytes(StandardCharsets.UTF_8)));
    }

    private static String responseWithAuthnContext(String classRef) {
        return responseWithStatements(authnStatement(classRef));
    }

    private static String authnStatement(String classRef) {
        return """
                <saml2:AuthnStatement AuthnInstant="2026-12-01T10:00:00.000Z">
                  <saml2:AuthnContext>
                    <saml2:AuthnContextClassRef>%s</saml2:AuthnContextClassRef>
                  </saml2:AuthnContext>
                </saml2:AuthnStatement>
                """.formatted(classRef);
    }

    private static String responseWithStatements(String statements) {
        return responseWithAssertions(assertion("assertion-1", statements));
    }

    private static String assertion(String id, String statements) {
        return """
                <saml2:Assertion ID="%s" IssueInstant="2026-12-01T10:00:00.000Z" Version="2.0">
                  <saml2:Issuer>https://id.bund.de/idp</saml2:Issuer>
                  <saml2:Subject>
                    <saml2:NameID Format="urn:oasis:names:tc:SAML:2.0:nameid-format:transient">subject-1</saml2:NameID>
                  </saml2:Subject>
                  %s
                </saml2:Assertion>
                """.formatted(id, statements);
    }

    private static String responseWithAssertions(String assertions) {
        return """
                <saml2p:Response xmlns:saml2p="urn:oasis:names:tc:SAML:2.0:protocol"
                                 xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion"
                                 ID="response-1" InResponseTo="request-1" IssueInstant="2026-12-01T10:00:00.000Z"
                                 Version="2.0" Destination="%s">
                  <saml2:Issuer>https://id.bund.de/idp</saml2:Issuer>
                  <saml2p:Status>
                    <saml2p:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/>
                  </saml2p:Status>
                  %s
                </saml2p:Response>
                """.formatted(BUNDID_ENDPOINT, assertions);
    }

    private static String responseWithStatus(String statusCode) {
        return """
                <saml2p:Response xmlns:saml2p="urn:oasis:names:tc:SAML:2.0:protocol"
                                 xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion"
                                 ID="response-1" InResponseTo="request-1" IssueInstant="2026-12-01T10:00:00.000Z"
                                 Version="2.0" Destination="%s">
                  <saml2:Issuer>https://id.bund.de/idp</saml2:Issuer>
                  <saml2p:Status>
                    <saml2p:StatusCode Value="%s"/>
                  </saml2p:Status>
                </saml2p:Response>
                """.formatted(BUNDID_ENDPOINT, statusCode);
    }
}
