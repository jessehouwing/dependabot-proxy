package handlers

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/dependabot/proxy/internal/config"
)

func azureDevOpsOrganizationCred(fields map[string]any) config.Credential {
	cred := config.Credential{"type": "azure_devops_organization"}
	for k, v := range fields {
		cred[k] = v
	}
	return cred
}

func azureDevOpsOrganizationRequest(t *testing.T, handler *AzureDevOpsOrganizationHandler, method, rawURL string) *http.Request {
	t.Helper()
	req := httptest.NewRequestWithContext(t.Context(), method, rawURL, nil)
	return handleRequestAndClose(handler, req, nil)
}

func TestAzureDevOpsOrganizationHandler_PAT(t *testing.T) {
	handler := NewAzureDevOpsOrganizationHandler(config.Credentials{
		azureDevOpsOrganizationCred(map[string]any{"url": "https://dev.azure.com/contoso", "token": "pat"}),
	}, testOIDCClient)

	authenticated := []struct{ method, url string }{
		{http.MethodGet, "https://dev.azure.com/contoso/_apis/distributedtask/tasks?allversions=true"},
		{http.MethodGet, "https://dev.azure.com/Contoso/_apis/resourceareas/69d21c00-f135-441b-b5ce-3626378e0819"},
		{http.MethodHead, "https://dev.azure.com/contoso/_apis/distributedtask/tasks"},
		{http.MethodGet, "https://extmgmt.dev.azure.com/contoso/_apis/extensionmanagement/installedextensions"},
		{http.MethodPost, "https://marketplace.visualstudio.com/_apis/public/gallery/extensionquery"},
	}
	for _, tc := range authenticated {
		req := azureDevOpsOrganizationRequest(t, handler, tc.method, tc.url)
		assertHasBasicAuth(t, req, "", "pat", tc.method+" "+tc.url)
	}

	unauthenticated := []struct{ method, url string }{
		{http.MethodGet, "https://dev.azure.com/contoso/project/_git/repo/info/refs?service=git-upload-pack"},
		{http.MethodGet, "https://dev.azure.com/contoso/project/_apis/git/repositories"},
		{http.MethodGet, "https://dev.azure.com/contoso/_apisx/tasks"},
		{http.MethodGet, "https://dev.azure.com/other/_apis/distributedtask/tasks"},
		{http.MethodPost, "https://dev.azure.com/contoso/_apis/distributedtask/tasks"},
		{http.MethodGet, "http://dev.azure.com/contoso/_apis/distributedtask/tasks"},
		{http.MethodGet, "https://extmgmt.dev.azure.com/other/_apis/extensionmanagement/installedextensions"},
		{http.MethodGet, "https://marketplace.visualstudio.com/_apis/public/gallery/extensionquery"},
		{http.MethodPost, "https://marketplace.visualstudio.com/_apis/public/gallery/publishers/contoso/extensions"},
		{http.MethodGet, "https://app.vssps.visualstudio.com/_apis/resourceareas/69d21c00-f135-441b-b5ce-3626378e0819"},
	}
	for _, tc := range unauthenticated {
		req := azureDevOpsOrganizationRequest(t, handler, tc.method, tc.url)
		assertUnauthenticated(t, req, tc.method+" "+tc.url)
	}
}

func TestAzureDevOpsOrganizationHandler_TokenWithUsername(t *testing.T) {
	handler := NewAzureDevOpsOrganizationHandler(config.Credentials{
		azureDevOpsOrganizationCred(map[string]any{"url": "https://dev.azure.com/contoso", "token": "user:pat"}),
	}, testOIDCClient)

	req := azureDevOpsOrganizationRequest(t, handler, http.MethodGet, "https://dev.azure.com/contoso/_apis/distributedtask/tasks")
	assertHasBasicAuth(t, req, "user", "pat", "token with username")
}

func TestAzureDevOpsOrganizationHandler_UsernamePassword(t *testing.T) {
	handler := NewAzureDevOpsOrganizationHandler(config.Credentials{
		azureDevOpsOrganizationCred(map[string]any{"url": "https://dev.azure.com/contoso/", "username": "user", "password": "pat"}),
	}, testOIDCClient)

	req := azureDevOpsOrganizationRequest(t, handler, http.MethodGet, "https://dev.azure.com/contoso/_apis/distributedtask/tasks")
	assertHasBasicAuth(t, req, "user", "pat", "username and password")
}

func TestAzureDevOpsOrganizationHandler_LegacyHost(t *testing.T) {
	handler := NewAzureDevOpsOrganizationHandler(config.Credentials{
		azureDevOpsOrganizationCred(map[string]any{"url": "https://contoso.visualstudio.com", "token": "pat"}),
	}, testOIDCClient)

	for _, rawURL := range []string{
		"https://contoso.visualstudio.com/_apis/distributedtask/tasks",
		"https://extmgmt.dev.azure.com/contoso/_apis/extensionmanagement/installedextensions",
	} {
		req := azureDevOpsOrganizationRequest(t, handler, http.MethodGet, rawURL)
		assertHasBasicAuth(t, req, "", "pat", rawURL)
	}

	req := azureDevOpsOrganizationRequest(t, handler, http.MethodGet, "https://dev.azure.com/contoso/_apis/distributedtask/tasks")
	assertUnauthenticated(t, req, "legacy credential does not apply to dev.azure.com")
}

func TestAzureDevOpsOrganizationHandler_SkipsUnusableCredentials(t *testing.T) {
	handler := NewAzureDevOpsOrganizationHandler(config.Credentials{
		azureDevOpsOrganizationCred(map[string]any{"url": "https://dev.azure.com/contoso"}),
		azureDevOpsOrganizationCred(map[string]any{"url": "https://dev.azure.com/contoso/project", "token": "pat"}),
		azureDevOpsOrganizationCred(map[string]any{"url": "https://dev.azure.com/con%2Ftoso", "token": "pat"}),
		azureDevOpsOrganizationCred(map[string]any{"url": "http://dev.azure.com/contoso", "token": "pat"}),
		azureDevOpsOrganizationCred(map[string]any{"url": "https://example.com/contoso", "token": "pat"}),
		{"type": "nuget_feed", "url": "https://dev.azure.com/contoso", "token": "pat"},
	}, testOIDCClient)

	assert.Empty(t, handler.scopes)
	req := azureDevOpsOrganizationRequest(t, handler, http.MethodGet, "https://dev.azure.com/contoso/_apis/distributedtask/tasks")
	assertUnauthenticated(t, req, "no usable credential")
}

func TestAzureDevOpsOrganizationHandler_GitSourceOverlap(t *testing.T) {
	creds := config.Credentials{
		testGitSourceCred("dev.azure.com", "x-access-token", "git-pat"),
		azureDevOpsOrganizationCred(map[string]any{"url": "https://dev.azure.com/contoso", "token": "org-pat"}),
	}
	gitHandler := NewGitServerHandler(creds, nil)
	orgHandler := NewAzureDevOpsOrganizationHandler(creds, testOIDCClient)

	run := func(rawURL string) *http.Request {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, rawURL, nil)
		req = handleRequestAndClose(gitHandler, req, nil)
		return handleRequestAndClose(orgHandler, req, nil)
	}

	assertHasBasicAuth(t, run("https://dev.azure.com/contoso/_apis/distributedtask/tasks"), "", "org-pat", "organization API uses organization credential")
	assertHasBasicAuth(t, run("https://dev.azure.com/contoso/project/_git/repo/info/refs"), "x-access-token", "git-pat", "git traffic keeps git_source credential")
}

func TestAzureDevOpsOrganizationHosts(t *testing.T) {
	assert.ElementsMatch(t, azureDevOpsOrganizationDerivedHosts, azureDevOpsOrganizationHosts(config.Credentials{
		azureDevOpsOrganizationCred(map[string]any{"url": "https://contoso.visualstudio.com", "tenant-id": "t", "client-id": "c"}),
	}))
	assert.Empty(t, azureDevOpsOrganizationHosts(config.Credentials{
		testGitSourceCred("dev.azure.com", "x-access-token", "pat"),
		azureDevOpsOrganizationCred(map[string]any{"url": "https://example.com/contoso", "token": "pat"}),
	}))
}

func TestEgressAllowlist_AzureDevOpsOrganizationDerivedHosts(t *testing.T) {
	derived := []string{
		"https://dev.azure.com/contoso/_apis/distributedtask/tasks",
		"https://extmgmt.dev.azure.com/contoso/_apis/extensionmanagement/installedextensions",
		"https://marketplace.visualstudio.com/_apis/public/gallery/extensionquery",
		"https://app.vssps.visualstudio.com/_apis/resourceareas/69d21c00-f135-441b-b5ce-3626378e0819",
	}

	orgHandler := newEgressHandlerWithCreds(config.Credentials{
		azureDevOpsOrganizationCred(map[string]any{"url": "https://dev.azure.com/contoso", "token": "pat"}),
	})
	for _, rawURL := range derived {
		assert.Nil(t, egressResult(t, orgHandler, rawURL), "allowed: "+rawURL)
	}

	gitHandler := newEgressHandlerWithCreds(config.Credentials{
		testGitSourceCred("dev.azure.com", "x-access-token", "pat"),
	})
	for _, rawURL := range derived[1:] {
		assert.NotNil(t, egressResult(t, gitHandler, rawURL), "blocked for git_source only: "+rawURL)
	}
}
