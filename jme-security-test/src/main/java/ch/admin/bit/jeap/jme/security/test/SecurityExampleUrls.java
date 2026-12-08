package ch.admin.bit.jeap.jme.security.test;

/**
 * Base URLs of the services of one running instance of the security example, each including the context path of the
 * service and without a trailing slash, for example {@code http://localhost:8090/jme-security-client-service}.
 *
 * @param authServer            the OAuth authorization server, {@code jme-security-auth-scs}
 * @param clientService         {@code jme-security-client-service}
 * @param resourceService       {@code jme-security-resource-service}
 * @param clientResourceService {@code jme-security-clientresource-service}
 * @param scs                   {@code jme-security-scs}, serving the UI
 */
public record SecurityExampleUrls(String authServer,
                                  String clientService,
                                  String resourceService,
                                  String clientResourceService,
                                  String scs) {

    public static final String AUTH_SERVER_NAME = "jme-security-auth-scs";
    public static final String CLIENT_SERVICE_NAME = "jme-security-client-service";
    public static final String RESOURCE_SERVICE_NAME = "jme-security-resource-service";
    public static final String CLIENT_RESOURCE_SERVICE_NAME = "jme-security-clientresource-service";
    public static final String SCS_NAME = "jme-security-scs";

    public SecurityExampleUrls {
        authServer = withoutTrailingSlash(authServer);
        clientService = withoutTrailingSlash(clientService);
        resourceService = withoutTrailingSlash(resourceService);
        clientResourceService = withoutTrailingSlash(clientResourceService);
        scs = withoutTrailingSlash(scs);
    }

    /**
     * The URLs of an instance whose services are all reachable under the same origin, distinguished by their context
     * paths only - which is how the example is usually deployed behind an ingress, e.g. {@code https://example.org}
     * results in {@code https://example.org/jme-security-client-service} etc.
     *
     * @param origin scheme, host and (optionally) port shared by all services, without a path
     */
    public static SecurityExampleUrls sharedOrigin(String origin) {
        String base = withoutTrailingSlash(origin) + "/";
        return new SecurityExampleUrls(
                base + AUTH_SERVER_NAME,
                base + CLIENT_SERVICE_NAME,
                base + RESOURCE_SERVICE_NAME,
                base + CLIENT_RESOURCE_SERVICE_NAME,
                base + SCS_NAME);
    }

    /**
     * The URLs of the services started locally as described in the README, each with the port of its {@code local}
     * profile.
     */
    public static SecurityExampleUrls localDefaults() {
        return new SecurityExampleUrls(
                "http://localhost:8081/" + AUTH_SERVER_NAME,
                "http://localhost:8090/" + CLIENT_SERVICE_NAME,
                "http://localhost:8070/" + RESOURCE_SERVICE_NAME,
                "http://localhost:8060/" + CLIENT_RESOURCE_SERVICE_NAME,
                "http://localhost:8080/" + SCS_NAME);
    }

    private static String withoutTrailingSlash(String url) {
        if (url == null) {
            throw new IllegalArgumentException("All base URLs of the security example are required");
        }
        return url.endsWith("/") ? url.substring(0, url.length() - 1) : url;
    }
}
