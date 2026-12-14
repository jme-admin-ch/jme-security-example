package ch.admin.bit.jeap.jme.security;

import ch.admin.bit.jeap.jme.security.test.SecurityExampleUrls;
import ch.admin.bit.jeap.jme.security.test.SecuritySmokeChecks;
import ch.admin.bit.jeap.jme.test.BootServiceSpringIntegrationTestBase;
import com.microsoft.playwright.Browser;
import com.microsoft.playwright.BrowserContext;
import com.microsoft.playwright.BrowserType;
import com.microsoft.playwright.Locator;
import com.microsoft.playwright.Page;
import com.microsoft.playwright.Playwright;
import com.microsoft.playwright.PlaywrightException;
import io.restassured.http.ContentType;
import io.restassured.path.json.JsonPath;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInstance;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Pattern;

import static ch.admin.bit.jeap.jme.security.test.SecuritySmokeChecks.PARTNER_READ_ROLE;
import static com.microsoft.playwright.assertions.PlaywrightAssertions.assertThat;
import static io.restassured.RestAssured.given;
import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.contains;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.equalTo;

/**
 * End-to-end test of the security example: starts the OAuth mock server and all example services with their 'local'
 * profiles on free ports and exercises the features of the jEAP security starter the example demonstrates.
 * <p>
 * Most of the checks are the published {@link SecuritySmokeChecks}, which deployments of the example run as
 * after-deployment smoke tests as well. The tests that need more than the HTTP interfaces of a running instance - the
 * secret of a client, the credentials of a basic auth protected endpoint, additional service instances, exact metric
 * values - are part of this test only.
 * <p>
 * Started services and access chains:
 * <ul>
 *     <li>auth-scs: the OAuth mock server issuing the tokens of all example clients</li>
 *     <li>client-service -> resource-service</li>
 *     <li>client-service -> clientresource-service -> resource-service</li>
 *     <li>client-service -> scs (current user endpoint)</li>
 *     <li>browser -> scs (UI) -> auth-scs (authorization code flow), see {@link SecurityUiPlaywrightIT}</li>
 *     <li>a second resource-service instance with a deliberately misconfigured introspection client</li>
 *     <li>a third resource-service instance used exclusively by the token introspection caching test</li>
 * </ul>
 */
class SecurityExampleIT extends BootServiceSpringIntegrationTestBase {

    private static final List<Integer> SERVICE_PORTS = reserveFreePorts(7);
    private static final int AUTH_PORT_INDEX = 0;
    private static final int RESOURCE_PORT_INDEX = 1;
    private static final int CLIENT_RESOURCE_PORT_INDEX = 2;
    private static final int SCS_PORT_INDEX = 3;
    private static final int CLIENT_PORT_INDEX = 4;
    private static final int MISCONFIGURED_RESOURCE_PORT_INDEX = 5;
    private static final int CACHING_RESOURCE_PORT_INDEX = 6;

    private static final String RESOURCE_MODULE = SecurityExampleUrls.RESOURCE_SERVICE_NAME;
    private static final String AUTH_BASE_URL = baseUrl(AUTH_PORT_INDEX, SecurityExampleUrls.AUTH_SERVER_NAME);
    private static final String RESOURCE_BASE_URL = baseUrl(RESOURCE_PORT_INDEX, RESOURCE_MODULE);
    private static final String MISCONFIGURED_RESOURCE_BASE_URL = baseUrl(MISCONFIGURED_RESOURCE_PORT_INDEX, RESOURCE_MODULE);
    private static final String CACHING_RESOURCE_BASE_URL = baseUrl(CACHING_RESOURCE_PORT_INDEX, RESOURCE_MODULE);
    private static final String CLIENT_RESOURCE_BASE_URL = baseUrl(CLIENT_RESOURCE_PORT_INDEX, SecurityExampleUrls.CLIENT_RESOURCE_SERVICE_NAME);
    private static final String SCS_BASE_URL = baseUrl(SCS_PORT_INDEX, SecurityExampleUrls.SCS_NAME);
    private static final String CLIENT_BASE_URL = baseUrl(CLIENT_PORT_INDEX, SecurityExampleUrls.CLIENT_SERVICE_NAME);

    private static final SecuritySmokeChecks CHECKS = new SecuritySmokeChecks(new SecurityExampleUrls(
            AUTH_BASE_URL, CLIENT_BASE_URL, RESOURCE_BASE_URL, CLIENT_RESOURCE_BASE_URL, SCS_BASE_URL));

    private static final String JWK_SET_URL = AUTH_BASE_URL + "/.well-known/jwks.json";
    private static final String INTROSPECTION_URL = AUTH_BASE_URL + "/oauth2/introspect";

    private static final String SERVER_PORT_PROPERTY = "server.port";
    private static final String ISSUER_PROPERTY = "jeap.security.oauth2.resourceserver.authorization-server.issuer";
    private static final String JWK_SET_URI_PROPERTY = "jeap.security.oauth2.resourceserver.authorization-server.jwk-set-uri";
    private static final String INTROSPECTION_URI_PROPERTY = "jeap.security.oauth2.resourceserver.authorization-server.introspection.uri";
    private static final String INTROSPECTION_CLIENT_ID_PROPERTY = "jeap.security.oauth2.resourceserver.authorization-server.introspection.client-id";
    private static final String RESOURCE_URL_PROPERTY = "jme.security.client.resource-url";

    private static final String RESOURCE_ID = RESOURCE_MODULE;
    private static final String AUDIENCE_CLAIM = "aud";
    private static final String ROLES_PRUNED_CHARS_CLAIM = "roles_pruned_chars";

    // Clients registered on the OAuth mock server (see application-local.yml of jme-security-auth-scs)
    private static final String CLIENT_SERVICE_CLIENT_ID = "jme-security-client-service";
    private static final String ROLES_PRUNED_CLIENT_ID = "jme-security-client-service-roles-pruned";
    private static final String ALTERNATE_ROLES_CLIENT_ID = "jme-security-client-service-alternate-roles";
    private static final String BP_SCOPED_CLIENT_ID = "jme-security-client-service-bpscoped";
    // The resource service introspects with the client whose id equals its resource id (the mock server requires the
    // introspection client id to be contained in the audience of the introspected token, like Keycloak does).
    private static final String INTROSPECTION_CLIENT_ID = RESOURCE_ID;
    private static final String CLIENT_SECRET = "secret";

    // Credentials of the basic auth protected 'info' endpoints
    private static final String BASIC_AUTH_USER = "user";
    private static final String BASIC_AUTH_PASSWORD = "secret";

    // The bproles scope of a client with 'bproles-scope-enabled' selects the business partners whose roles are
    // included in the token: a single partner ('bproles:11111') or all partners ('bproles:*'), no scope -> no bproles.
    private static final String ALL_PARTNERS_BPROLES_SCOPE = "bproles:*";

    private static final String PARTNERS_PATH = "/api/partners";
    private static final String INFO_PATH = "/api/info";
    private static final String INTROSPECTED_ROLES_PATH = "/api/introspected-roles";
    private static final String PARTNER_1 = "Partner 1";

    // Prometheus endpoint of the resource service (see jeap.monitor.prometheus in its application.yml) and the names
    // of the token introspection metrics of the security starter as exposed on it
    private static final String PROMETHEUS_PATH = "/actuator/prometheus";
    private static final String PROMETHEUS_USER = "prometheus";
    private static final String PROMETHEUS_PASSWORD = "secret";
    private static final String INTROSPECTION_CACHE_LOOKUPS_METRIC = "jeap_security_token_introspection_cache_lookups_total";
    private static final String INTROSPECTION_ENDPOINT_REQUESTS_METRIC = "jeap_security_token_introspection_endpoint_requests_seconds_count";
    private static final String CACHE_HIT_LABEL = "result=\"hit\"";
    private static final String CACHE_MISS_LABEL = "result=\"miss\"";

    @BeforeAll
    static void startServices() throws Exception {
        // The OAuth2 clients resolve the issuer of the mock server at startup -> start the mock server first. The
        // mock server only accepts the redirect URIs it has registered for the UI, which it builds from 'scs-url'.
        startService(SecurityExampleUrls.AUTH_SERVER_NAME, AUTH_BASE_URL, Map.of(
                SERVER_PORT_PROPERTY, port(AUTH_PORT_INDEX),
                "mockserver.base-url", AUTH_BASE_URL,
                "scs-url", SCS_BASE_URL + "/"));
        startService(RESOURCE_MODULE, RESOURCE_BASE_URL, Map.of(
                SERVER_PORT_PROPERTY, port(RESOURCE_PORT_INDEX),
                ISSUER_PROPERTY, AUTH_BASE_URL,
                JWK_SET_URI_PROPERTY, JWK_SET_URL,
                INTROSPECTION_URI_PROPERTY, INTROSPECTION_URL));
        // A second, deliberately misconfigured resource service instance that introspects with a client whose id is
        // not contained in the audience of the tokens issued for the resource service (see
        // introspectionRejectsTokenIfIntrospectionClientIsNotContainedInItsAudience).
        startService(RESOURCE_MODULE, MISCONFIGURED_RESOURCE_BASE_URL, Map.of(
                SERVER_PORT_PROPERTY, port(MISCONFIGURED_RESOURCE_PORT_INDEX),
                ISSUER_PROPERTY, AUTH_BASE_URL,
                JWK_SET_URI_PROPERTY, JWK_SET_URL,
                INTROSPECTION_URI_PROPERTY, INTROSPECTION_URL,
                INTROSPECTION_CLIENT_ID_PROPERTY, CLIENT_SERVICE_CLIENT_ID));
        // A third resource service instance (configured like the first one) that is used by the token introspection
        // caching test only: the test asserts exact increments of the introspection metrics of the instance, which
        // no other test must interfere with (see resourceServiceIntrospectsRepeatedlyPresentedTokenOnlyOnceThanksToIntrospectionCache).
        startService(RESOURCE_MODULE, CACHING_RESOURCE_BASE_URL, Map.of(
                SERVER_PORT_PROPERTY, port(CACHING_RESOURCE_PORT_INDEX),
                ISSUER_PROPERTY, AUTH_BASE_URL,
                JWK_SET_URI_PROPERTY, JWK_SET_URL,
                INTROSPECTION_URI_PROPERTY, INTROSPECTION_URL));
        startService(SecurityExampleUrls.CLIENT_RESOURCE_SERVICE_NAME, CLIENT_RESOURCE_BASE_URL, Map.of(
                SERVER_PORT_PROPERTY, port(CLIENT_RESOURCE_PORT_INDEX),
                ISSUER_PROPERTY, AUTH_BASE_URL,
                JWK_SET_URI_PROPERTY, JWK_SET_URL,
                RESOURCE_URL_PROPERTY, RESOURCE_BASE_URL));
        // The SCS depends on the UI module: starting both in the same reactor resolves the UI from the reactor instead
        // of requiring an installed UI artifact (spring-boot:run is skipped on the UI module, see its pom). The UI
        // talks to the mock server from the browser, so its origin is part of the content security policy of the SCS.
        startService("jme-security-ui," + SecurityExampleUrls.SCS_NAME, SCS_BASE_URL, Map.of(
                SERVER_PORT_PROPERTY, port(SCS_PORT_INDEX),
                "auth-server-origin", "http://localhost:" + port(AUTH_PORT_INDEX),
                ISSUER_PROPERTY, AUTH_BASE_URL,
                JWK_SET_URI_PROPERTY, JWK_SET_URL));
        startService(SecurityExampleUrls.CLIENT_SERVICE_NAME, CLIENT_BASE_URL, Map.of(
                SERVER_PORT_PROPERTY, port(CLIENT_PORT_INDEX),
                "spring.security.oauth2.client.provider.local-mock.issuer-uri", AUTH_BASE_URL,
                RESOURCE_URL_PROPERTY, RESOURCE_BASE_URL,
                "jme.security.client.client-resource-url", CLIENT_RESOURCE_BASE_URL,
                "jme.security.client.scs-url", SCS_BASE_URL));
    }

    // --- the published smoke checks, see SecuritySmokeChecks ---

    @Test
    @SuppressWarnings("java:S2699") // the assertions are made inside SecuritySmokeChecks
    void authorizationServerIsReady() {
        CHECKS.waitUntilAuthorizationServerReady();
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

    // --- tests that need the credentials of the local example or additional service instances ---

    @Test
    void clientResourceServiceFallsBackToItsOwnTokenOnBasicAuthProtectedEndpoint() {
        // createForClientRegistryIdPreferringTokenFromIncomingRequest() without a token in the incoming request:
        // the basic auth protected 'info' endpoint calls the OAuth2 protected partner resource with the service's own token
        given()
                .auth().preemptive().basic(BASIC_AUTH_USER, BASIC_AUTH_PASSWORD)
                .get(CLIENT_RESOURCE_BASE_URL + INFO_PATH)
                .then()
                .statusCode(200)
                .body(containsString("Partners instead of info:"))
                .body(containsString(PARTNER_1));
    }

    @Test
    void resourceServiceInfoEndpointAcceptsBasicAuth() {
        given()
                .auth().preemptive().basic(BASIC_AUTH_USER, BASIC_AUTH_PASSWORD)
                .get(RESOURCE_BASE_URL + INFO_PATH)
                .then()
                .statusCode(200)
                .body(equalTo("Some info"));
    }

    @Test
    void introspectionRejectsTokenIfIntrospectionClientIsNotContainedInItsAudience() {
        // A token with pruned roles must be introspected by the resource to see the roles associated with the token.
        String prunedRolesToken = fetchAccessToken(AUTH_BASE_URL, ROLES_PRUNED_CLIENT_ID, CLIENT_SECRET);
        assertThat(tokenClaims(prunedRolesToken)).containsKey(ROLES_PRUNED_CHARS_CLAIM);
        assertThat(tokenAudience(prunedRolesToken)).containsExactly(RESOURCE_ID);

        // The mock server (like Keycloak) only reports a token as active on introspection if the introspecting client
        // is contained in the token's audience. The correctly configured resource service introspects with its own id
        // -> the pruned roles are restored
        given()
                .auth().oauth2(prunedRolesToken)
                .get(RESOURCE_BASE_URL + PARTNERS_PATH)
                .then()
                .statusCode(200)
                .body(containsString(PARTNER_1));

        // The misconfigured resource service introspects with the id of the client service: the token passes the
        // audience validation of the resource, but its introspection reports it as inactive -> token rejected
        given()
                .auth().oauth2(prunedRolesToken)
                .get(MISCONFIGURED_RESOURCE_BASE_URL + PARTNERS_PATH)
                .then()
                .statusCode(401);

        // Tokens with embedded roles are not introspected in the 'lightweight' mode -> the misconfiguration goes
        // unnoticed for them
        String tokenWithEmbeddedRoles = fetchAccessToken(AUTH_BASE_URL, CLIENT_SERVICE_CLIENT_ID, CLIENT_SECRET);
        given()
                .auth().oauth2(tokenWithEmbeddedRoles)
                .get(MISCONFIGURED_RESOURCE_BASE_URL + PARTNERS_PATH)
                .then()
                .statusCode(200)
                .body(containsString(PARTNER_1));
    }

    @Test
    void resourceServiceIntrospectsRepeatedlyPresentedTokenOnlyOnceThanksToIntrospectionCache() {
        // The 'local' profile of the resource service caches the introspection responses of the mock server. A fresh
        // token with pruned roles is not yet known to the cache -> the resource service must introspect it on the
        // introspection endpoint once, further requests with the same token are served from the cache. The cache
        // lookups and the requests to the introspection endpoint are observed through the metrics of the security
        // starter on the Prometheus endpoint of the resource service.
        //
        // CAUTION: The metrics are counters global to the resource service instance and the assertions expect exact
        // increments. The test therefore runs against a resource service instance of its own. On an instance shared
        // with other tests (or with any other traffic introspecting tokens at the same time), their introspections
        // would show up in the counters as well and the test would become flaky - which is also why it is not one of
        // the published smoke checks.
        String prunedRolesToken = fetchAccessToken(AUTH_BASE_URL, ROLES_PRUNED_CLIENT_ID, CLIENT_SECRET);
        IntrospectionMetrics beforeFirstRequest = readIntrospectionMetrics(CACHING_RESOURCE_BASE_URL);

        // first request: cache miss -> introspection endpoint queried, response cached
        SecuritySmokeChecks.assertPrunedRolesRecoveredByIntrospection(
                getIntrospectedRolesFromResourceService(CACHING_RESOURCE_BASE_URL, prunedRolesToken));
        IntrospectionMetrics afterFirstRequest = readIntrospectionMetrics(CACHING_RESOURCE_BASE_URL);
        assertThat(afterFirstRequest.cacheMisses()).isEqualTo(beforeFirstRequest.cacheMisses() + 1);
        assertThat(afterFirstRequest.cacheHits()).isEqualTo(beforeFirstRequest.cacheHits());
        assertThat(afterFirstRequest.endpointRequests()).isEqualTo(beforeFirstRequest.endpointRequests() + 1);

        // second request with the same token: cache hit -> the cached response enriches the token exactly like the
        // fresh introspection did, without a request to the introspection endpoint
        SecuritySmokeChecks.assertPrunedRolesRecoveredByIntrospection(
                getIntrospectedRolesFromResourceService(CACHING_RESOURCE_BASE_URL, prunedRolesToken));
        IntrospectionMetrics afterSecondRequest = readIntrospectionMetrics(CACHING_RESOURCE_BASE_URL);
        assertThat(afterSecondRequest.cacheHits()).isEqualTo(afterFirstRequest.cacheHits() + 1);
        assertThat(afterSecondRequest.cacheMisses()).isEqualTo(afterFirstRequest.cacheMisses());
        assertThat(afterSecondRequest.endpointRequests()).isEqualTo(afterFirstRequest.endpointRequests());
    }

    @Test
    void strictAudienceValidationAcceptsOnlyTokensAddressingTheResource() {
        // The token of the client service addresses the resource service in its 'aud' claim -> accepted
        String tokenWithAudience = fetchAccessToken(AUTH_BASE_URL, CLIENT_SERVICE_CLIENT_ID, CLIENT_SECRET);
        assertThat(tokenAudience(tokenWithAudience)).contains(RESOURCE_ID);
        given()
                .auth().oauth2(tokenWithAudience)
                .get(RESOURCE_BASE_URL + PARTNERS_PATH)
                .then()
                .statusCode(200)
                .body(containsString(PARTNER_1));

        // The introspection client of the resource service is not meant to call any resource, its tokens carry no
        // audience -> rejected as the resource service only accepts tokens that address it in their 'aud' claim.
        String tokenWithoutAudience = fetchAccessToken(AUTH_BASE_URL, INTROSPECTION_CLIENT_ID, CLIENT_SECRET);
        assertThat(tokenAudience(tokenWithoutAudience)).isEmpty();
        given()
                .auth().oauth2(tokenWithoutAudience)
                .get(RESOURCE_BASE_URL + PARTNERS_PATH)
                .then()
                .statusCode(401);
    }

    @Test
    void semanticAuthorizationAcceptsRolesInAlternateSyntax() {
        // The roles of 'jme-security-client-service-alternate-roles' grant 'partner read' in the eIAM syntax
        String accessToken = fetchAccessToken(AUTH_BASE_URL, ALTERNATE_ROLES_CLIENT_ID, CLIENT_SECRET);

        given()
                .auth().oauth2(accessToken)
                .get(RESOURCE_BASE_URL + PARTNERS_PATH)
                .then()
                .statusCode(200)
                .body(containsString(PARTNER_1));
    }

    @Test
    void businessPartnerRolesRestrictPartnerListToGrantedPartners() {
        // 'jme-security-client-service-bpscoped' has 'partner read' only for the partner 11111 -> only Partner 1 listed
        String accessToken = fetchAccessToken(BP_SCOPED_CLIENT_ID, ALL_PARTNERS_BPROLES_SCOPE);

        given()
                .auth().oauth2(accessToken)
                .get(RESOURCE_BASE_URL + PARTNERS_PATH)
                .then()
                .statusCode(200)
                .body("id", contains("11111"));
    }

    @Test
    void accessToPartnerWithoutMatchingBusinessPartnerRoleIsDenied() {
        // 'jme-security-client-service-bpscoped' has 'partner read' for the partner 11111 but only 'foo bar' for 22222
        String accessToken = fetchAccessToken(BP_SCOPED_CLIENT_ID, ALL_PARTNERS_BPROLES_SCOPE);

        given()
                .auth().oauth2(accessToken)
                .get(RESOURCE_BASE_URL + PARTNERS_PATH + "/11111")
                .then()
                .statusCode(200)
                .body("name", equalTo(PARTNER_1));
        given()
                .auth().oauth2(accessToken)
                .get(RESOURCE_BASE_URL + PARTNERS_PATH + "/22222")
                .then()
                .statusCode(403);
        given()
                .auth().oauth2(accessToken)
                .get(RESOURCE_BASE_URL + "/api/things/3") // Thing3 belongs to the partner 22222 -> denied by @PostAuthorize
                .then()
                .statusCode(403);
    }

    /**
     * The OAuth 2.0 integration of the UI with its backend and the authorization server, driven through a real
     * browser: the UI packaged in the SCS runs the authorization code flow with PKCE against the OAuth mock server
     * jme-security-auth-scs - not against a mock in the test, as the browser tests of jme-security-scs do - and calls
     * the API of the SCS with the access token it obtained.
     * <p>
     * Only this combination proves that the parts fit together the way they are configured: the client id and the
     * redirect URIs of the UI are registered at the authorization server, the content security policy of the SCS lets
     * the browser talk to the authorization server, and the SCS accepts the tokens the authorization server issues for
     * the UI (its strict audience validation requires the SCS in their 'aud' claim).
     * <p>
     * The test uses the system installation of Google Chrome through the Playwright "chrome" channel instead of
     * downloading a browser. Without such an installation it is skipped, unless the system property
     * {@value #REQUIRE_BROWSER_PROPERTY} is set (as the build pipeline does), in which case it fails.
     */
    @Nested
    @TestInstance(TestInstance.Lifecycle.PER_CLASS)
    class SecurityUiPlaywrightIT {

        static final String REQUIRE_BROWSER_PROPERTY = "requireBrowser";

        private static final String CLAIMS_TITLE = "Claims";
        private static final String TOKEN_CLAIMS_TITLE = "Claims in Token (rest-call to backend)";
        private static final String CURRENT_USER_TITLE = "Current-User Information from Token (rest-call to backend)";
        private static final String ROLES_TITLE = "Roles assigned to user (rest-call to backend)";
        // The label of the logout button in the header, in the default language of the UI (German) as well as in
        // English, which the UI may pick from the browser.
        private static final Pattern LOG_OUT = Pattern.compile("Abmelden|Log out");

        private Playwright playwright;
        private Browser browser;

        @BeforeAll
        void launchBrowser() {
            playwright = Playwright.create(new Playwright.CreateOptions()
                    .setEnv(Map.of("PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD", "1")));
            browser = launchSystemChrome(playwright);
        }

        @AfterAll
        void closeBrowser() {
            if (browser != null) {
                browser.close();
            }
            if (playwright != null) {
                playwright.close();
            }
        }

        @Test
        @DisplayName("A user logs in to the UI at the authorization server, and the SCS accepts the token of the UI")
        void userLogsInAtAuthorizationServerAndUiCallsScsWithItsToken() {
            try (BrowserContext context = browser.newContext()) {
                Page page = context.newPage();
                // The API endpoints of the SCS the UI called with an access token. Only the paths are recorded,
                // never a token.
                Set<String> callsWithToken = ConcurrentHashMap.newKeySet();
                page.onRequest(request -> {
                    if (request.url().startsWith(SCS_BASE_URL + "/api/")
                            && request.headerValue("authorization") != null
                            && request.headerValue("authorization").startsWith("Bearer ")) {
                        callsWithToken.add(URI.create(request.url()).getPath());
                    }
                });

                // The start page of the UI is protected by a route guard, which sends a user without a session to
                // the login form of the mock server - the authorization request of the UI has been accepted there.
                page.navigate(SCS_BASE_URL + "/");
                page.waitForURL(url -> url.startsWith(AUTH_BASE_URL + "/openIdMockServerLogin"));

                // The route of the UI requires 'partner read' (see app-routing.module.ts), which the UI client of the
                // mock server offers as a business partner role.
                Locator partnerReadRoles = page.locator("input[name=bproles][value*='" + PARTNER_READ_ROLE + "']");
                assertThat(partnerReadRoles.count()).isPositive();
                for (Locator role : partnerReadRoles.all()) {
                    role.check();
                }
                page.click("#submit-button");

                // Back in the UI, with a session: the claims of the ID token are shown, and the cards filled by the
                // calls to the SCS show the data the SCS read from the access token.
                page.waitForURL(url -> url.startsWith(SCS_BASE_URL + "/user"));
                assertThat(card(page, CLAIMS_TITLE)).containsText("\"sub\"");
                assertThat(card(page, TOKEN_CLAIMS_TITLE)).containsText("\"sub\"");
                assertThat(card(page, TOKEN_CLAIMS_TITLE)).containsText(SecurityExampleUrls.SCS_NAME);
                assertThat(card(page, CURRENT_USER_TITLE)).containsText("fooBar");
                assertThat(card(page, ROLES_TITLE)).containsText(PARTNER_READ_ROLE);
                assertThat(headerButton(page, LOG_OUT)).isVisible();

                assertThat(callsWithToken).contains(
                        "/" + SecurityExampleUrls.SCS_NAME + "/api/v1/claims",
                        "/" + SecurityExampleUrls.SCS_NAME + "/api/v1/roles",
                        "/" + SecurityExampleUrls.SCS_NAME + "/api/current-user");
            }
        }

        private Locator headerButton(Page page, Pattern label) {
            return page.locator("ob-master-layout button").filter(new Locator.FilterOptions().setHasText(label));
        }

        /** The JSON shown in the card with the given title on the claims page of the UI. */
        private Locator card(Page page, String title) {
            return page.getByText(title, new Page.GetByTextOptions().setExact(true)).first()
                    .locator("xpath=ancestor::mat-card[1]").locator("pre");
        }

        /**
         * Launches the system installation of Google Chrome. Not every developer machine has one, so by default the
         * test is skipped when there is none. Where a browser is part of the build environment, the build passes
         * {@code -DrequireBrowser=true} and a missing browser fails the build instead: it would silently remove the
         * only proof that a user can log in to the UI.
         */
        private Browser launchSystemChrome(Playwright playwright) {
            try {
                return playwright.chromium().launch(new BrowserType.LaunchOptions().setChannel("chrome").setHeadless(true));
            } catch (PlaywrightException e) {
                if (Boolean.getBoolean(REQUIRE_BROWSER_PROPERTY)) {
                    throw new IllegalStateException("No system installation of Google Chrome found, although "
                            + REQUIRE_BROWSER_PROPERTY + " is set", e);
                }
                return Assumptions.abort(
                        "Skipping the browser test, no system installation of Google Chrome found: " + e.getMessage());
            }
        }
    }

    @SuppressWarnings("SameParameterValue")
    private static JsonPath getIntrospectedRolesFromResourceService(String resourceBaseUrl, String token) {
        return given()
                .auth().oauth2(token)
                .get(resourceBaseUrl + INTROSPECTED_ROLES_PATH)
                .then()
                .statusCode(200)
                .extract().jsonPath();
    }

    @SuppressWarnings("SameParameterValue")
    private static IntrospectionMetrics readIntrospectionMetrics(String resourceBaseUrl) {
        String prometheusMetrics = given()
                .auth().preemptive().basic(PROMETHEUS_USER, PROMETHEUS_PASSWORD)
                .get(resourceBaseUrl + PROMETHEUS_PATH)
                .then()
                .statusCode(200)
                .extract().asString();
        return new IntrospectionMetrics(
                sumMetricSamples(prometheusMetrics, INTROSPECTION_CACHE_LOOKUPS_METRIC, CACHE_HIT_LABEL),
                sumMetricSamples(prometheusMetrics, INTROSPECTION_CACHE_LOOKUPS_METRIC, CACHE_MISS_LABEL),
                sumMetricSamples(prometheusMetrics, INTROSPECTION_ENDPOINT_REQUESTS_METRIC));
    }

    /**
     * Sums the samples of a metric in the Prometheus text format (one sample per line: name, labels in curly braces
     * and the value, e.g. {@code name{issuer="...",result="hit"} 3.0}) over all label sets containing the given labels.
     * A metric that has not been registered yet (no samples) sums up to zero.
     */
    private static long sumMetricSamples(String prometheusMetrics, String metricName, String... labels) {
        return prometheusMetrics.lines()
                .filter(line -> line.startsWith(metricName + "{") || line.startsWith(metricName + " "))
                .filter(line -> Arrays.stream(labels).allMatch(line::contains))
                .mapToLong(line -> (long) Double.parseDouble(line.substring(line.lastIndexOf(' ') + 1)))
                .sum();
    }

    private record IntrospectionMetrics(long cacheHits, long cacheMisses, long endpointRequests) {
    }

    private static String baseUrl(int portIndex, String contextPath) {
        return "http://localhost:" + SERVICE_PORTS.get(portIndex) + "/" + contextPath;
    }

    private static String port(int portIndex) {
        return String.valueOf(SERVICE_PORTS.get(portIndex));
    }

    @SuppressWarnings("SameParameterValue")
    private static String fetchAccessToken(String clientId, String scope) {
        return given()
                .baseUri(AUTH_BASE_URL)
                .contentType(ContentType.URLENC)
                .formParam("grant_type", "client_credentials")
                .formParam("client_id", clientId)
                .formParam("client_secret", CLIENT_SECRET)
                .formParam("scope", scope)
                .when()
                .post("/oauth2/token")
                .then()
                .statusCode(200)
                .extract()
                .path("access_token");
    }

    private static Map<String, Object> tokenClaims(String jwt) {
        String payload = new String(Base64.getUrlDecoder().decode(jwt.split("\\.")[1]), StandardCharsets.UTF_8);
        return JsonPath.from(payload).getMap("$");
    }

    private static List<String> tokenAudience(String jwt) {
        // A single audience value may be serialized as a plain string instead of an array (RFC 7519, section 4.1.3)
        Object audience = tokenClaims(jwt).get(AUDIENCE_CLAIM);
        return switch (audience) {
            case null -> List.of();
            case String single -> List.of(single);
            case List<?> multiple -> multiple.stream().map(String::valueOf).toList();
            default -> throw new IllegalStateException("Unexpected audience claim value: " + audience);
        };
    }
}
