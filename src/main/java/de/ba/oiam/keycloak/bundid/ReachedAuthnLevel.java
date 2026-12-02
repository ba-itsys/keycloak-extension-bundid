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

import java.util.Comparator;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.stream.Stream;
import org.keycloak.dom.saml.v2.assertion.AssertionType;
import org.keycloak.dom.saml.v2.assertion.AuthnContextClassRefType;
import org.keycloak.dom.saml.v2.assertion.AuthnContextType;
import org.keycloak.dom.saml.v2.assertion.AuthnStatementType;
import org.keycloak.dom.saml.v2.protocol.ResponseType;
import org.keycloak.dom.saml.v2.protocol.StatusResponseType;

/**
 * Reads the highest recognized STORK level from the {@code AuthnContextClassRef} values of the first SAML assertion.
 * Other class refs, such as the Password class, are ignored. Keycloak also processes only the first assertion.
 */
final class ReachedAuthnLevel {

    private ReachedAuthnLevel() {}

    /**
     * @return the highest known STORK level among all {@code AuthnStatement} class refs in the first assertion
     */
    static Optional<AuthnLevel> of(StatusResponseType statusResponse) {
        return classRefStream(statusResponse)
                .flatMap(classRef -> AuthnLevel.fromFullname(classRef).stream())
                .max(Comparator.comparingInt(AuthnLevel::getLevel));
    }

    /**
     * @return all {@code AuthnContextClassRef} values of every {@code AuthnStatement} in the first assertion
     */
    static List<String> classRefs(StatusResponseType statusResponse) {
        return classRefStream(statusResponse).toList();
    }

    private static Stream<String> classRefStream(StatusResponseType statusResponse) {
        return firstAssertion(statusResponse).stream()
                .flatMap(ReachedAuthnLevel::authnStatements)
                .flatMap(statement -> classRef(statement).stream());
    }

    private static Optional<String> classRef(AuthnStatementType statement) {
        return Optional.ofNullable(statement.getAuthnContext())
                .map(AuthnContextType::getSequence)
                .map(AuthnContextType.AuthnContextTypeSequence::getClassRef)
                .map(AuthnContextClassRefType::getValue)
                .map(Objects::toString);
    }

    private static Optional<AssertionType> firstAssertion(StatusResponseType statusResponse) {
        if (!(statusResponse instanceof ResponseType response)) {
            return Optional.empty();
        }
        return response.getAssertions().stream().findFirst().map(ResponseType.RTChoiceType::getAssertion);
    }

    private static Stream<AuthnStatementType> authnStatements(AssertionType assertion) {
        return assertion.getStatements().stream()
                .filter(AuthnStatementType.class::isInstance)
                .map(AuthnStatementType.class::cast);
    }
}
