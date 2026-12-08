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
    void partnersAuthorizedByRole() {
        CHECKS.checkPartnersAuthorizedByRole();
    }

    @Test
    void thingsAuthorizedByRole() {
        CHECKS.checkThingsAuthorizedByRole();
    }

    @Test
    void thingsAuthorizedByOperationOnly() {
        CHECKS.checkThingsAuthorizedByOperationOnly();
    }

    @Test
    void clientResourceServiceTokenStrategies() {
        CHECKS.checkClientResourceServiceTokenStrategies();
    }

    @Test
    void configuredRestClients() {
        CHECKS.checkConfiguredRestClients();
    }

    @Test
    void basicAuthProtectedEndpoint() {
        CHECKS.checkBasicAuthProtectedEndpoint();
    }

    @Test
    void resourceServiceRejectsAnonymousRequests() {
        CHECKS.checkResourceServiceRejectsAnonymousRequests();
    }

    @Test
    void tokenIntrospection() {
        CHECKS.checkTokenIntrospection();
    }

    @Test
    void currentUserEndpoint() {
        CHECKS.checkCurrentUserEndpoint();
    }

    @Test
    void businessPartnerScopedToken() {
        CHECKS.checkBusinessPartnerScopedToken();
    }

    @Test
    void scsServesUiAndProtectsItsApi() {
        CHECKS.checkScsServesUiAndProtectsItsApi();
    }
}
