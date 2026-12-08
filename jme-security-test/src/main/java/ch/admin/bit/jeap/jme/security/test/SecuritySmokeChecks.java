package ch.admin.bit.jeap.jme.security.test;

import io.restassured.path.json.JsonPath;
import io.restassured.response.Response;
import io.restassured.response.ValidatableResponse;
import org.awaitility.core.ConditionTimeoutException;

import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicReference;

import static io.restassured.RestAssured.given;
import static org.awaitility.Awaitility.await;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.hasItems;
import static org.hamcrest.Matchers.not;
import static org.hamcrest.Matchers.notNullValue;

/**
 * Checks that verify a running instance of the security example from the outside, through the HTTP interfaces of its
 * services only.
 * <p>
 * The checks live in {@code src/main/java} and are published as part of the {@code jme-security-test} artifact, so
 * that deployments of the example can run them as after-deployment smoke tests. They are also what the integration
 * test of this example verifies, against services it starts itself.
 * <p>
 * Every check holds on any instance of the example that runs with the OAuth clients and roles of the example, because
 * the client service obtains all the tokens itself: no check needs a client secret or a password. Checks that do (e.g.
 * calls to the resource service with a token issued for a particular client) are part of the integration test only.
 * <p>
 * A failed check throws an {@link AssertionError}, a check that cannot be carried out at all throws an
 * {@link IllegalStateException}.
 */
public final class SecuritySmokeChecks {

    private static final String PARTNERS_PATH = "/api/partners";
    private static final String THINGS_PATH = "/api/things";
    private static final String OPERATION_THINGS_PATH = "/api/operation-things";
    private static final String INFO_PATH = "/api/info";
    private static final String INTROSPECTED_ROLES_PATH = "/api/introspected-roles";
    private static final String CURRENT_USER_PATH = "/api/current-user";
    private static final String TARGET_CLIENT_RESOURCE = "?target=clientresource";

    private static final String PARTNER_1 = "Partner 1";
    private static final String PARTNER_2 = "Partner 2";
    private static final String THING_1 = "Thing1";
    private static final String THING_2 = "Thing2";
    private static final String THING_3 = "Thing3";
    private static final String THING_9 = "Thing9";

    /** Roles of the client 'jme-security-client-service', in the standard syntax system_@resource_#operation. */
    public static final String PARTNER_READ_ROLE = "jme_@partner_#read";
    public static final String THING_READ_ROLE = "jme_@thing_#read";

    /** OpenID Connect discovery document of an authorization server, relative to its base URL. */
    private static final String OPENID_CONFIGURATION_PATH = "/.well-known/openid-configuration";
    private static final Duration DEFAULT_READINESS_TIMEOUT = Duration.ofMinutes(2);
    private static final Duration READINESS_POLL_INTERVAL = Duration.ofSeconds(2);

    private final SecurityExampleUrls urls;

    /**
     * Creates the checks for one instance of the example.
     *
     * @param urls base URLs of the services of the instance to check
     */
    public SecuritySmokeChecks(SecurityExampleUrls urls) {
        this.urls = urls;
    }

    // --- readiness ---

    /**
     * Waits until the authorization server of the instance serves its OpenID Connect discovery document, waiting at
     * most two minutes.
     *
     * @see #waitUntilAuthorizationServerReady(Duration)
     */
    public void waitUntilAuthorizationServerReady() {
        waitUntilAuthorizationServerReady(DEFAULT_READINESS_TIMEOUT);
    }

    /**
     * Waits until the authorization server of the instance serves its OpenID Connect discovery document, by polling
     * {@code /.well-known/openid-configuration} until it answers with 200 and an {@code issuer}.
     * <p>
     * All services of the example depend on the authorization server, but it is deployed as a service of its own:
     * after a deployment it can still be rolling out while the smoke test of another service already runs. Waiting
     * for it turns that race into a wait instead of a failed deployment verification.
     *
     * @param timeout how long to wait; the first attempt is made immediately
     * @throws IllegalStateException if the authorization server is still not ready when the timeout has passed
     */
    public void waitUntilAuthorizationServerReady(Duration timeout) {
        String discoveryUrl = urls.authServer() + OPENID_CONFIGURATION_PATH;
        // Awaitility polls on a thread of its own, so the reason of the last attempt is handed back through a
        // reference: it turns the timeout into a message that says why the server was not ready.
        AtomicReference<String> lastAttempt = new AtomicReference<>("did not answer");
        try {
            await().atMost(timeout)
                    .pollDelay(Duration.ZERO)
                    .pollInterval(READINESS_POLL_INTERVAL)
                    .until(() -> servesDiscoveryDocument(discoveryUrl, lastAttempt));
        } catch (ConditionTimeoutException e) {
            throw new IllegalStateException("The authorization server did not become ready within " + timeout + ": "
                    + discoveryUrl + " " + lastAttempt.get(), e);
        }
    }

    private static boolean servesDiscoveryDocument(String discoveryUrl, AtomicReference<String> lastAttempt) {
        try {
            Response response = given().when().get(discoveryUrl);
            if (response.getStatusCode() == 200 && response.jsonPath().getString("issuer") != null) {
                return true;
            }
            lastAttempt.set("answered with status " + response.getStatusCode());
        } catch (Exception e) {
            // A server that is not up yet refuses the connection, and REST Assured lets that checked
            // java.net.ConnectException through - which is the normal case here, not an error.
            lastAttempt.set("was not reachable: " + e);
        }
        return false;
    }

    // --- client-service -> resource-service: semantic authorization ---
    // The client service authenticates with the client 'jme-security-client-service' whose user roles grant 'read' on
    // the resources 'partner' and 'thing' for all business partners.

    /**
     * Checks the declarative and programmatic semantic authorization of the partner resource:
     * {@code hasRole('partner','read')} with {@code hasRoleForAllPartners()} for the list,
     * {@code hasRoleForPartner(...)} before and after the method invocation, and
     * {@code jeapSemanticAuthorization.hasRoleForPartner()} in code.
     */
    public void checkPartnersAuthorizedByRole() {
        getFromClientService(PARTNERS_PATH)
                .body(containsString("Partner list:"))
                .body(containsString(PARTNER_1))
                .body(containsString(PARTNER_2))
                .body(containsString("Partner 8"))
                .body(containsString("Partner 9"));
        getFromClientService(PARTNERS_PATH + "/11111")
                .body(containsString("Partner '11111' data:"))
                .body(containsString("\"externalRef\":\"eins\""))
                .body(containsString(PARTNER_1));
        getFromClientService(PARTNERS_PATH + "/eins")
                .body(containsString("\"id\":\"11111\""))
                .body(containsString(PARTNER_1));
        getFromClientService(PARTNERS_PATH + "/eins/name")
                .body(equalTo("Partner 'eins' name: " + PARTNER_1));
    }

    /**
     * Checks the semantic authorization of the thing resource, which belongs to a partner: all things, the things of
     * one partner and a single thing authorized by its partner after the method invocation.
     */
    public void checkThingsAuthorizedByRole() {
        getFromClientService(THINGS_PATH)
                .body(containsString("Got things:"))
                .body(containsString(THING_1))
                .body(containsString(THING_3))
                .body(containsString(THING_9));
        getFromClientService(PARTNERS_PATH + "/11111/things")
                .body(containsString(THING_1))
                .body(containsString(THING_2))
                .body(not(containsString(THING_3)));
        getFromClientService(THINGS_PATH + "/1")
                .body(containsString("Got thing with id '1':"))
                .body(containsString("\"partnerId\":\"11111\""))
                .body(containsString(THING_1));
    }

    /**
     * Checks the authorization by operation only ({@code hasOperation('read')}, {@code hasOperationForPartner(...)}
     * and {@code jeapSemanticAuthorization.hasOperationForPartner()}), regardless of the resource.
     */
    public void checkThingsAuthorizedByOperationOnly() {
        getFromClientService(OPERATION_THINGS_PATH)
                .body(containsString("operation-only auth"))
                .body(containsString(THING_1))
                .body(containsString(THING_3))
                .body(containsString(THING_9));
        getFromClientService(OPERATION_THINGS_PATH + "/partners/11111")
                .body(containsString(THING_1))
                .body(containsString(THING_2))
                .body(not(containsString(THING_3)));
        getFromClientService(OPERATION_THINGS_PATH + "/1")
                .body(containsString("Got thing with id '1' (operation-only auth):"))
                .body(containsString(THING_1));
    }

    // --- client-service -> clientresource-service -> resource-service: RestClient token strategies ---

    /**
     * Checks the token strategies of the jEAP OAuth2 RestClient in a service that is client and resource at the same
     * time: fetching its own token ({@code createForClientRegistryId()}), forwarding the incoming token
     * ({@code createForTokenFromIncomingRequest()}) and preferring the incoming token over its own one
     * ({@code createForClientRegistryIdPreferringTokenFromIncomingRequest()}).
     */
    public void checkClientResourceServiceTokenStrategies() {
        getFromClientService(PARTNERS_PATH + TARGET_CLIENT_RESOURCE)
                .body(containsString("Partner list:"))
                .body(containsString(PARTNER_1))
                .body(containsString(PARTNER_2));
        getFromClientService(PARTNERS_PATH + "/11111" + TARGET_CLIENT_RESOURCE)
                .body(containsString("Partner '11111' data:"))
                .body(containsString(PARTNER_1));
        getFromClientService(PARTNERS_PATH + "/eins" + TARGET_CLIENT_RESOURCE)
                .body(containsString("\"id\":\"11111\""))
                .body(containsString(PARTNER_1));
    }

    /**
     * Checks the RestClients the client service builds as described in the jEAP documentation on HTTP compression:
     * the default one and a customized one, both calling the resource service with a token of the client service.
     */
    public void checkConfiguredRestClients() {
        for (String restClient : List.of("restclient", "restclient-custom")) {
            getFromClientService("/api/httptest/" + restClient)
                    .body(containsString("Got things:"))
                    .body(containsString(THING_1))
                    .body(containsString(THING_9));
        }
    }

    // --- endpoints excluded from the OAuth2 protection of the security starter ---

    /**
     * Checks that the OAuth2 protection of the security starter can be replaced by basic authentication for some
     * endpoints: the 'info' endpoint of the resource service answers 401 without credentials, and the client service
     * (which knows the credentials) gets the info from it.
     */
    public void checkBasicAuthProtectedEndpoint() {
        get(urls.resourceService() + INFO_PATH, 401);
        getFromClientService(INFO_PATH)
                .body(equalTo("Info : Some info"));
    }

    /**
     * Checks that the protected endpoints of the resource service reject requests without an access token.
     */
    public void checkResourceServiceRejectsAnonymousRequests() {
        get(urls.resourceService() + PARTNERS_PATH, 401);
        get(urls.resourceService() + THINGS_PATH, 401);
    }

    // --- token introspection (introspection mode 'lightweight' on the resource service) ---

    /**
     * Checks the 'lightweight' token introspection of the resource service: a token with embedded roles is not
     * introspected, while the roles of 'jme-security-client-service-roles-pruned', which exceed the pruning limit of
     * the authorization server and are therefore not embedded in its token, are recovered by introspection.
     */
    public void checkTokenIntrospection() {
        JsonPath notIntrospected = getFromClientService(INTROSPECTED_ROLES_PATH)
                .extract().jsonPath(); // the client service forwards the JSON of the resource service as text/plain
        assertThat(!notIntrospected.getBoolean("hasBeenIntrospected"),
                "Expected a token with embedded roles not to be introspected: " + notIntrospected.prettify());
        assertThat(notIntrospected.getInt("rolesPrunedChars") == 0
                        && notIntrospected.getList("userroles").isEmpty()
                        && notIntrospected.getMap("bproles").isEmpty(),
                "Expected no roles to be recovered for a token with embedded roles: " + notIntrospected.prettify());

        assertPrunedRolesRecoveredByIntrospection(getFromClientService(INTROSPECTED_ROLES_PATH + "?pruned=true")
                .extract().jsonPath());
    }

    /**
     * Asserts the introspected roles response for a token of 'jme-security-client-service-roles-pruned': the roles of
     * the client exceed the pruning limit of the authorization server and are therefore not embedded in the token,
     * the resource service has to fetch them from the introspection endpoint (or its introspection cache).
     *
     * @param introspectedRoles the response of the resource service's {@code /api/introspected-roles} endpoint
     */
    public static void assertPrunedRolesRecoveredByIntrospection(JsonPath introspectedRoles) {
        assertThat(introspectedRoles.getBoolean("hasBeenIntrospected"),
                "Expected a token with pruned roles to be introspected: " + introspectedRoles.prettify());
        assertThat(introspectedRoles.getInt("rolesPrunedChars") > 0,
                "Expected the token to report pruned roles: " + introspectedRoles.prettify());
        assertThat(introspectedRoles.getList("userroles", String.class).containsAll(List.of(
                        PARTNER_READ_ROLE, THING_READ_ROLE,
                        "jme_@some-resource-1_#some-operation-1", "jme_@some-resource-2_#some-operation-2")),
                "Expected the pruned roles to be recovered by introspection: " + introspectedRoles.prettify());
        assertThat(introspectedRoles.getMap("bproles").isEmpty(),
                "Expected no business partner roles: " + introspectedRoles.prettify());
    }

    // --- client-service -> scs: current user endpoint of the security starter ---

    /**
     * Checks the current user endpoint of the security starter on the SCS, called by the client service: it returns
     * the roles as they appear in the token, in the standard syntax as well as in the eIAM syntax
     * system_@resource_!operation (client 'jme-security-client-service-alternate-roles'), and the value added by the
     * {@code JeapCurrentUserCustomizer} of the SCS.
     */
    public void checkCurrentUserEndpoint() {
        getFromClientService(CURRENT_USER_PATH)
                .body("subject", notNullValue())
                .body("userRoles", hasItems(PARTNER_READ_ROLE, THING_READ_ROLE))
                .body("myCustomValue", equalTo("fooBar"));
        getFromClientService(CURRENT_USER_PATH + "?alternateRoles=true")
                .body("userRoles", hasItems("jme_@partner_!read", "jme_@thing_!read"))
                .body("myCustomValue", equalTo("fooBar"));
    }

    // --- dynamic scope 'bproles:<partner>' restricting the business partner roles in the token ---

    /**
     * Checks the dynamic scope {@code bproles:<partner>}: 'jme-security-client-service-bpscoped' has roles for the
     * partners 11111 and 22222, the client service requests its token with the scope {@code bproles:11111} and gets
     * the roles of that partner only.
     */
    public void checkBusinessPartnerScopedToken() {
        Map<String, Object> bproles = getFromClientService("/api/bproles?scoped=true")
                .extract().jsonPath().getMap("$");
        assertThat(bproles.keySet().equals(Set.of("11111")),
                "Expected the business partner roles of partner 11111 only but got " + bproles);
    }

    // --- scs: the UI and its backend ---

    /**
     * Checks that the SCS serves the UI and the configuration the UI needs for its login, and that the API of the SCS
     * is protected: the UI start page and its configuration are public, the claims and roles answer 401 without a
     * token.
     */
    public void checkScsServesUiAndProtectsItsApi() {
        get(urls.scs() + "/", 200)
                .body(containsString("<app-root"));
        get(urls.scs() + "/api/configuration", 200)
                .body("authority", notNullValue())
                .body("clientId", notNullValue())
                .body("redirectUrl", notNullValue());
        get(urls.scs() + "/api/v1/claims", 401);
        get(urls.scs() + "/api/v1/roles", 401);
    }

    private ValidatableResponse getFromClientService(String path) {
        return get(urls.clientService() + path, 200);
    }

    /**
     * A GET request that has to answer with the given status. A status mismatch names the URL, as a smoke test that
     * fails on a deployed instance has to say which service did not answer as expected.
     */
    private static ValidatableResponse get(String url, int expectedStatus) {
        Response response = given().when().get(url);
        if (response.getStatusCode() != expectedStatus) {
            throw new AssertionError("Expected GET " + url + " to answer " + expectedStatus + " but it answered "
                    + response.getStatusCode() + ": " + abbreviate(response.asString()));
        }
        return response.then().log().ifValidationFails();
    }

    private static void assertThat(boolean condition, String message) {
        if (!condition) {
            throw new AssertionError(message);
        }
    }

    private static String abbreviate(String text) {
        return text.length() <= 500 ? text : text.substring(0, 500) + "...";
    }
}
