package handlers

import (
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/elazarl/goproxy"

	"github.com/dependabot/proxy/internal/config"
	"github.com/dependabot/proxy/internal/helpers"
	"github.com/dependabot/proxy/internal/logging"
	"github.com/dependabot/proxy/internal/oidc"
)

const (
	azureDevOpsOrganizationCredentialType = "azure_devops_organization"
	azureDevOpsCloudHost                  = "dev.azure.com"
	azureDevOpsExtensionManagementHost    = "extmgmt.dev.azure.com"
	azureDevOpsMarketplaceHost            = "marketplace.visualstudio.com"
	azureDevOpsGlobalResourceAreaHost     = "app.vssps.visualstudio.com"
	azureDevOpsMarketplaceQueryPath       = "/_apis/public/gallery/extensionquery"
)

// azureDevOpsOrganizationNamePattern matches an Azure DevOps organization name.
// It is interpolated into the extension management scope, so it must be a
// single path segment.
var azureDevOpsOrganizationNamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]*$`)

// azureDevOpsOrganizationDerivedHosts are the fixed hosts, beyond the
// organization host itself, that an azure_devops_organization registry reaches:
// extension management and the Marketplace (both authenticated, see
// azureDevOpsOrganizationScopes) and the anonymous global resource-area lookup
// used to locate the Marketplace. They are multi-tenant hosts with the tenant in
// the path, so they are only ever allowed per job, never as static defaults.
var azureDevOpsOrganizationDerivedHosts = []string{
	azureDevOpsExtensionManagementHost,
	azureDevOpsMarketplaceHost,
	azureDevOpsGlobalResourceAreaHost,
}

// AzureDevOpsOrganizationHandler authenticates the Azure DevOps REST API calls
// made for an azure_devops_organization registry: the organization's task and
// resource-area APIs, its installed extensions, and Marketplace extension
// queries. Authentication is scoped to the REST API paths of the configured
// organization, so git traffic to the same host keeps using git_source
// credentials.
type AzureDevOpsOrganizationHandler struct {
	scopes       []azureDevOpsOrganizationScope
	oidcRegistry *oidc.OIDCRegistry
}

type azureDevOpsOrganizationScope struct {
	url      string
	methods  []string
	username string
	password string
	oidc     *oidc.OIDCCredential
}

// NewAzureDevOpsOrganizationHandler returns a new AzureDevOpsOrganizationHandler.
func NewAzureDevOpsOrganizationHandler(creds config.Credentials, client *http.Client) *AzureDevOpsOrganizationHandler {
	handler := AzureDevOpsOrganizationHandler{oidcRegistry: oidc.NewOIDCRegistry(client)}

	for _, cred := range creds {
		if cred.Type() != azureDevOpsOrganizationCredentialType {
			continue
		}

		rawURL := cred.GetString("url")
		scopes, ok := azureDevOpsOrganizationScopes(rawURL)
		if !ok {
			logging.RequestLogf(nil, "skipping azure devops organization credential with unsupported url %s", sanitizedURL(rawURL))
			continue
		}

		oidcCredential, _ := oidc.CreateOIDCCredential(cred, client)
		if oidcCredential != nil {
			for i := range scopes {
				scopes[i].oidc = oidcCredential
			}
			logging.RequestLogf(nil, "registered %s OIDC credentials for azure devops organization: %s", oidcCredential.Provider(), scopes[0].url)
		} else {
			if credentialIsAnonymous(cred) {
				continue
			}
			username, password := azureDevOpsOrganizationBasicAuth(cred)
			if password == "" {
				continue
			}
			for i := range scopes {
				scopes[i].username = username
				scopes[i].password = password
			}
		}

		handler.scopes = append(handler.scopes, scopes...)
	}

	return &handler
}

// HandleRequest adds auth to an Azure DevOps organization API request.
func (h *AzureDevOpsOrganizationHandler) HandleRequest(req *http.Request, proxyCtx *goproxy.ProxyCtx) (*http.Request, *http.Response) {
	if req.URL.Scheme != "https" || len(h.scopes) == 0 {
		return req, nil
	}

	scope := h.scopeForRequest(req)
	if scope == nil {
		return req, nil
	}

	if scope.oidc != nil {
		h.oidcRegistry.TryAuthCredential(req, proxyCtx, scope.oidc)
		return req, nil
	}

	logging.RequestLogf(proxyCtx, "* authenticating azure devops organization request (host: %s, basic auth)", helpers.GetHost(req))
	helpers.SetBasicAuthorization(req, scope.username, scope.password)
	return req, nil
}

func (h *AzureDevOpsOrganizationHandler) scopeForRequest(req *http.Request) *azureDevOpsOrganizationScope {
	requestPath := strings.ToLower(req.URL.EscapedPath())
	for i := range h.scopes {
		scope := &h.scopes[i]
		if !helpers.MethodPermitted(req, scope.methods...) {
			continue
		}
		scopeURL, err := url.Parse(scope.url)
		if err != nil || !helpers.CredentialURLMatchesRequest(req, scope.url, false) {
			continue
		}
		if helpers.PathMatches(requestPath, strings.ToLower(scopeURL.EscapedPath())) {
			return scope
		}
	}
	return nil
}

// azureDevOpsOrganizationScopes returns the URL prefixes and methods to
// authenticate for an organization URL of the form https://dev.azure.com/{org}
// or https://{org}.visualstudio.com.
func azureDevOpsOrganizationScopes(rawURL string) ([]azureDevOpsOrganizationScope, bool) {
	organizationURL, organization, ok := parseAzureDevOpsOrganizationURL(rawURL)
	if !ok {
		return nil, false
	}

	readMethods := []string{http.MethodGet, http.MethodHead}
	return []azureDevOpsOrganizationScope{
		{url: organizationURL + "/_apis", methods: readMethods},
		{url: "https://" + azureDevOpsExtensionManagementHost + "/" + organization + "/_apis", methods: readMethods},
		// The extension query is a read-only search that the Marketplace only
		// accepts as a POST. No other Marketplace route is authenticated.
		{url: "https://" + azureDevOpsMarketplaceHost + azureDevOpsMarketplaceQueryPath, methods: []string{http.MethodPost}},
	}, true
}

// parseAzureDevOpsOrganizationURL normalizes an Azure DevOps Services
// organization URL and returns it with the organization name.
func parseAzureDevOpsOrganizationURL(rawURL string) (string, string, bool) {
	parsed, err := helpers.ParseURLLax(strings.TrimSpace(rawURL))
	if err != nil || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return "", "", false
	}
	if parsed.Scheme != "" && !strings.EqualFold(parsed.Scheme, "https") {
		return "", "", false
	}
	if port := parsed.Port(); port != "" && port != "443" {
		return "", "", false
	}

	host := strings.ToLower(parsed.Hostname())
	segments := slices.DeleteFunc(strings.Split(parsed.EscapedPath(), "/"), func(s string) bool { return s == "" })

	var organization, organizationURL string
	switch {
	case host == azureDevOpsCloudHost && len(segments) == 1:
		organization = segments[0]
		organizationURL = "https://" + azureDevOpsCloudHost + "/" + organization
	case strings.HasSuffix(host, ".visualstudio.com") && len(segments) == 0:
		organization = strings.TrimSuffix(host, ".visualstudio.com")
		organizationURL = "https://" + host
	default:
		return "", "", false
	}

	if !azureDevOpsOrganizationNamePattern.MatchString(organization) {
		return "", "", false
	}
	return organizationURL, organization, true
}

// azureDevOpsOrganizationBasicAuth returns the Basic auth pair for a PAT. Azure
// DevOps ignores the username, so a bare token is sent as the password.
func azureDevOpsOrganizationBasicAuth(cred config.Credential) (string, string) {
	if token := cred.GetString("token"); token != "" {
		if username, password, found := strings.Cut(token, ":"); found {
			return username, password
		}
		return "", token
	}
	return cred.GetString("username"), cred.GetString("password")
}

// azureDevOpsOrganizationHosts returns the derived egress hosts for the job's
// azure_devops_organization credentials. The organization host itself is
// already allowed through the credential url.
func azureDevOpsOrganizationHosts(creds config.Credentials) []string {
	for _, cred := range creds {
		if cred.Type() != azureDevOpsOrganizationCredentialType {
			continue
		}
		if _, _, ok := parseAzureDevOpsOrganizationURL(cred.GetString("url")); ok {
			return azureDevOpsOrganizationDerivedHosts
		}
	}
	return nil
}

func sanitizedURL(rawURL string) string {
	parsed, err := helpers.ParseURLLax(rawURL)
	if err != nil {
		return "(invalid url)"
	}
	return parsed.Hostname() + parsed.EscapedPath()
}
