package ch.admin.bit.jeap.jme.security;

import ch.admin.bit.jeap.jme.security.test.SecurityExampleUrls;
import ch.admin.bit.jeap.jme.security.test.SecuritySmokeChecks;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfSystemProperty;

import java.time.Duration;

/**
 * Smoke test against an already running example, in contrast to {@link SecurityExampleIT} which starts the services
 * itself. It runs the published {@link SecuritySmokeChecks} the same way a deployment of the example runs them after
 * it has been deployed, just with the URLs of the local services.
 * <p>
 * Start all services with their {@code local} profiles as described in the README, then run
 * {@code ./mvnw verify -pl jme-security-test -DdeployStage=local -Dit.test=AfterDeploymentSmokeTestIT}. Without the
 * system property {@code deployStage} the test is skipped, because there is nothing running to check.
 */
@EnabledIfSystemProperty(named = "deployStage", matches = "local")
class AfterDeploymentSmokeTestIT {

    private static final SecuritySmokeChecks CHECKS = new SecuritySmokeChecks(SecurityExampleUrls.localDefaults());

    @BeforeAll
    static void waitForAuthorizationServer() {
        // Fail fast if the authorization server is not up, e.g. because it has not been started.
        CHECKS.waitUntilAuthorizationServerReady(Duration.ofSeconds(5));
    }

    @Test
    @SuppressWarnings("java:S2699") // the assertions are made inside SecuritySmokeChecks
    void partnersAuthorizedByRole() {
        CHECKS.checkPartnersAuthorizedByRole();
    }

    @Test
    @SuppressWarnings("java:S2699") // the assertions are made inside SecuritySmokeChecks
    void thingsAuthorizedByRole() {
        CHECKS.checkThingsAuthorizedByRole();
    }

    @Test
    @SuppressWarnings("java:S2699") // the assertions are made inside SecuritySmokeChecks
    void thingsAuthorizedByOperationOnly() {
        CHECKS.checkThingsAuthorizedByOperationOnly();
    }

    @Test
    @SuppressWarnings("java:S2699") // the assertions are made inside SecuritySmokeChecks
    void clientResourceServiceTokenStrategies() {
        CHECKS.checkClientResourceServiceTokenStrategies();
    }

    @Test
    @SuppressWarnings("java:S2699") // the assertions are made inside SecuritySmokeChecks
    void configuredRestClients() {
        CHECKS.checkConfiguredRestClients();
    }

    @Test
    @SuppressWarnings("java:S2699") // the assertions are made inside SecuritySmokeChecks
    void basicAuthProtectedEndpoint() {
        CHECKS.checkBasicAuthProtectedEndpoint();
    }

    @Test
    @SuppressWarnings("java:S2699") // the assertions are made inside SecuritySmokeChecks
    void resourceServiceRejectsAnonymousRequests() {
        CHECKS.checkResourceServiceRejectsAnonymousRequests();
    }

    @Test
    @SuppressWarnings("java:S2699") // the assertions are made inside SecuritySmokeChecks
    void tokenIntrospection() {
        CHECKS.checkTokenIntrospection();
    }

    @Test
    @SuppressWarnings("java:S2699") // the assertions are made inside SecuritySmokeChecks
    void currentUserEndpoint() {
        CHECKS.checkCurrentUserEndpoint();
    }

    @Test
    @SuppressWarnings("java:S2699") // the assertions are made inside SecuritySmokeChecks
    void businessPartnerScopedToken() {
        CHECKS.checkBusinessPartnerScopedToken();
    }

    @Test
    @SuppressWarnings("java:S2699") // the assertions are made inside SecuritySmokeChecks
    void scsServesUiAndProtectsItsApi() {
        CHECKS.checkScsServesUiAndProtectsItsApi();
    }
}
