package server

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gofiber/fiber/v2"
	hashiraft "github.com/hashicorp/raft"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	apiservice "github.com/tasansga/terraform-provider-grantory/api/service"
	"github.com/tasansga/terraform-provider-grantory/internal/api"
	"github.com/tasansga/terraform-provider-grantory/internal/config"
	"github.com/tasansga/terraform-provider-grantory/internal/storage"
	"github.com/tasansga/terraform-provider-grantory/internal/store"
)

func newTestApp(t *testing.T) (*fiber.App, func()) {
	t.Helper()

	cfg := config.Config{Database: t.TempDir()}
	srv, err := New(context.Background(), cfg)
	if err != nil {
		assert.NoError(t, err, "New() error")
		t.FailNow()
	}

	dataDir := filepath.Join(t.TempDir(), "api")
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		if cerr := srv.Close(); cerr != nil {
			t.Errorf("close server: %v", cerr)
		}
		assert.NoError(t, err, "mkdir data dir")
		t.FailNow()
	}

	storePath := filepath.Join(dataDir, "cli-test.db")
	sqlStore, err := storage.New(context.Background(), storePath)
	if err != nil {
		if cerr := srv.Close(); cerr != nil {
			t.Errorf("close server: %v", cerr)
		}
		assert.NoError(t, err, "storage.New() error")
		t.FailNow()
	}
	sqlStore.SetNamespace(store.DefaultNamespace)

	if err := sqlStore.Migrate(context.Background()); err != nil {
		if cerr := sqlStore.Close(); cerr != nil {
			t.Errorf("close store: %v", cerr)
		}
		if cerr := srv.Close(); cerr != nil {
			t.Errorf("close server: %v", cerr)
		}
		assert.NoError(t, err, "store.Migrate() error")
		t.FailNow()
	}

	app := fiber.New(fiber.Config{DisableStartupMessage: true})
	app.Get("/healthz", srv.handleHealth)
	app.Get("/readyz", srv.handleReadiness)
	app.Get("/meta", srv.handleMeta)
	app.Use(requestLoggingMiddleware())

	api := app.Group("/", func(c *fiber.Ctx) error {
		namespace := c.Get("REMOTE_USER")
		if namespace == "" {
			namespace = store.DefaultNamespace
		}
		c.Locals(storeCtxKey, sqlStore)
		c.Locals(namespaceCtxKey, namespace)
		defer c.Locals(storeCtxKey, nil)
		return c.Next()
	})
	registerHostRoutes(api)
	registerRequestRoutes(api)
	registerRegisterRoutes(api)
	registerSchemaDefinitionRoutes(api)
	registerGrantRoutes(api)
	api.Get("/metrics", srv.handleMetrics)
	api.Get("/index.html", srv.handleIndex)
	api.Get("/register.html", srv.handleRegisterPage)
	api.Get("/request.html", srv.handleRequestPage)
	api.Get("/grant.html", srv.handleGrantPage)
	api.Get("/schema.html", srv.handleSchemaPage)

	cleanup := func() {
		if err := sqlStore.Close(); err != nil {
			t.Errorf("close store: %v", err)
		}
		if err := srv.Close(); err != nil {
			t.Errorf("close server: %v", err)
		}
	}

	return app, cleanup
}

func sendTestRequest(t *testing.T, app *fiber.App, method, path string, headers map[string]string, body any) *http.Response {
	t.Helper()

	var buf io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			assert.NoError(t, err, "marshal body")
			t.FailNow()
		}
		buf = bytes.NewReader(data)
	}

	req := httptest.NewRequest(method, path, buf)
	for key, value := range headers {
		req.Header.Set(key, value)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	res, err := app.Test(req)
	if err != nil {
		assert.NoError(t, err, "test request error")
		t.FailNow()
	}
	return res
}

func sendRawTestRequest(t *testing.T, app *fiber.App, method, path string, headers map[string]string, rawBody []byte) *http.Response {
	t.Helper()

	var buf io.Reader
	if len(rawBody) > 0 {
		buf = bytes.NewReader(rawBody)
	}

	req := httptest.NewRequest(method, path, buf)
	for key, value := range headers {
		req.Header.Set(key, value)
	}
	if len(rawBody) > 0 {
		req.Header.Set("Content-Type", "application/json")
	}

	res, err := app.Test(req)
	if err != nil {
		assert.NoError(t, err, "test request error")
		t.FailNow()
	}
	return res
}

func decodeJSON[T any](t *testing.T, res *http.Response) T {
	t.Helper()
	defer func() {
		if err := res.Body.Close(); err != nil {
			t.Errorf("close response body: %v", err)
		}
	}()

	var result T
	if err := json.NewDecoder(res.Body).Decode(&result); err != nil {
		assert.NoError(t, err, "decode response")
		t.FailNow()
	}
	return result
}

func featureNames(features []api.FeatureInfo) []string {
	names := make([]string, 0, len(features))
	for _, feature := range features {
		names = append(names, feature.Name)
	}
	return names
}

func TestAPIEndpoints(t *testing.T) {
	t.Parallel()

	app, cleanup := newTestApp(t)
	defer cleanup()

	const namespaceHeader = "cli-user"
	headers := map[string]string{"REMOTE_USER": namespaceHeader}

	res := sendTestRequest(t, app, http.MethodGet, "/healthz", headers, nil)
	assert.Equal(t, http.StatusOK, res.StatusCode, "healthz status")

	res = sendTestRequest(t, app, http.MethodGet, "/readyz", headers, nil)
	assert.Equal(t, http.StatusOK, res.StatusCode, "readyz status")

	res = sendTestRequest(t, app, http.MethodGet, "/meta", headers, nil)
	assert.Equal(t, http.StatusOK, res.StatusCode, "meta status")
	meta := decodeJSON[MetaResponse](t, res)
	assert.Equal(t, api.APIVersion, meta.APIVersion, "meta api version")
	assert.NotEmpty(t, meta.ServerVersion, "meta server version")
	assert.NotEmpty(t, meta.Features, "meta features")
	assert.Contains(t, featureNames(meta.Features), "requests.list.filter.has_grant", "meta features")

	res = sendTestRequest(t, app, http.MethodGet, "/hosts", headers, nil)
	assert.Equal(t, http.StatusOK, res.StatusCode, "list hosts status")
	hostsBefore := decodeJSON[[]storage.Host](t, res)
	assert.Len(t, hostsBefore, 0, "expected no hosts initially")

	hostPayload := map[string]any{"labels": map[string]string{"env": "test"}, "unique_key": "host-unique"}
	res = sendTestRequest(t, app, http.MethodPost, "/hosts", headers, hostPayload)
	assert.Equal(t, http.StatusCreated, res.StatusCode, "create host status")
	host := decodeJSON[storage.Host](t, res)
	assert.Equal(t, "host-unique", host.UniqueKey, "host should expose unique key")
	res = sendTestRequest(t, app, http.MethodGet, fmt.Sprintf("/hosts/%s", host.ID), headers, nil)
	assert.Equal(t, http.StatusOK, res.StatusCode, "get host status")
	loadedHost := decodeJSON[storage.Host](t, res)
	assert.Equal(t, "host-unique", loadedHost.UniqueKey, "loaded host should expose unique key")

	labelsUpdate := map[string]any{"labels": map[string]string{"env": "prod"}}
	res = sendTestRequest(t, app, http.MethodPatch, fmt.Sprintf("/hosts/%s/labels", host.ID), headers, labelsUpdate)
	assert.Equal(t, http.StatusOK, res.StatusCode, "update host labels status")
	updatedHost := decodeJSON[storage.Host](t, res)
	assert.Equal(t, "prod", updatedHost.Labels["env"], "labels should update")

	res = sendTestRequest(t, app, http.MethodGet, "/hosts", headers, nil)
	assert.Equal(t, http.StatusOK, res.StatusCode, "list hosts status")
	hostsAfter := decodeJSON[[]storage.Host](t, res)
	assert.Len(t, hostsAfter, 1, "expected one host after creation")

	reqPayload := map[string]any{
		"host_id": host.ID,
		"mutable": true,
		"payload": map[string]string{
			"name": "db request",
		},
	}
	res = sendTestRequest(t, app, http.MethodPost, "/requests", headers, reqPayload)
	assert.Equal(t, http.StatusCreated, res.StatusCode, "create request status")
	req := decodeJSON[storage.Request](t, res)
	assert.Equal(t, host.ID, req.HostID, "request should reference host")
	assert.NotEmpty(t, req.ID, "request should report generated ID")
	reqID := req.ID

	res = sendTestRequest(t, app, http.MethodGet, "/requests", headers, nil)
	assert.Equal(t, http.StatusOK, res.StatusCode, "list requests status")
	reqList := decodeJSON[[]storage.Request](t, res)
	assert.Len(t, reqList, 1, "expected one request")
	assert.Equal(t, reqID, reqList[0].ID, "listed request should match created ID")

	res = sendTestRequest(t, app, http.MethodGet, fmt.Sprintf("/requests/%s", reqID), headers, nil)
	assert.Equal(t, http.StatusOK, res.StatusCode, "get request status")
	decodedReq := decodeJSON[storage.Request](t, res)
	assert.False(t, decodedReq.HasGrant, "new request should not yet have a grant")

	reqLabelUpdate := map[string]any{"labels": map[string]string{"env": "staging"}}
	res = sendTestRequest(t, app, http.MethodPatch, fmt.Sprintf("/requests/%s", reqID), headers, reqLabelUpdate)
	assert.Equal(t, http.StatusOK, res.StatusCode, "update request labels status")
	updatedReqLabels := decodeJSON[storage.Request](t, res)
	assert.Equal(t, "staging", updatedReqLabels.Labels["env"], "request labels should update")

	grantPayload := map[string]any{
		"request_id":      reqID,
		"request_version": 1,
		"payload":         map[string]string{"detail": "payload"},
	}
	res = sendTestRequest(t, app, http.MethodPost, "/grants", headers, grantPayload)
	assert.Equal(t, http.StatusCreated, res.StatusCode, "create grant status")
	grant := decodeJSON[storage.Grant](t, res)
	assert.Equal(t, reqID, grant.RequestID, "grant should reference request")
	assert.NotEmpty(t, grant.ID, "grant should expose generated ID")
	assert.EqualValues(t, 1, grant.RequestVersion, "grant should track request version")

	reqPayloadUpdate := map[string]any{"payload": map[string]any{"name": "db request v2"}}
	res = sendTestRequest(t, app, http.MethodPatch, fmt.Sprintf("/requests/%s", reqID), headers, reqPayloadUpdate)
	assert.Equal(t, http.StatusOK, res.StatusCode, "update request payload status")
	updatedReqPayload := decodeJSON[storage.Request](t, res)
	assert.EqualValues(t, 2, updatedReqPayload.Version, "request version should increment on payload update")

	grantUpdatePayload := map[string]any{
		"request_version": 2,
		"payload":         map[string]any{"detail": "payload-v2"},
	}
	res = sendTestRequest(t, app, http.MethodPatch, fmt.Sprintf("/grants/%s", grant.ID), headers, grantUpdatePayload)
	assert.Equal(t, http.StatusOK, res.StatusCode, "update grant payload status")
	updatedGrant := decodeJSON[storage.Grant](t, res)
	assert.EqualValues(t, 2, updatedGrant.RequestVersion, "grant version should follow request version")

	res = sendTestRequest(t, app, http.MethodGet, fmt.Sprintf("/requests/%s", reqID), headers, nil)
	assert.Equal(t, http.StatusOK, res.StatusCode, "get request after grant")
	updatedReq := decodeJSON[apiservice.Request](t, res)
	assert.True(t, updatedReq.HasGrant, "request should report grant presence")
	if assert.NotNil(t, updatedReq.Grant, "grant payload should be included") {
		if payload, ok := updatedReq.Grant["detail"]; ok {
			assert.Equal(t, "payload", payload, "grant payload detail should match")
		}
	}

	regPayload := map[string]any{"host_id": host.ID, "unique_key": "reg-unique", "payload": map[string]string{"ip": "10.1.1.1"}}
	res = sendTestRequest(t, app, http.MethodPost, "/registers", headers, regPayload)
	assert.Equal(t, http.StatusCreated, res.StatusCode, "create register status")
	reg := decodeJSON[storage.Register](t, res)
	assert.NotEmpty(t, reg.ID, "register should expose generated ID")
	assert.Equal(t, "reg-unique", reg.UniqueKey, "register should expose unique key")

	res = sendTestRequest(t, app, http.MethodGet, "/registers", headers, nil)
	assert.Equal(t, http.StatusOK, res.StatusCode, "list registers status")
	regList := decodeJSON[[]storage.Register](t, res)
	assert.Len(t, regList, 1, "expected one register")

	res = sendTestRequest(t, app, http.MethodGet, fmt.Sprintf("/registers/%s", reg.ID), headers, nil)
	assert.Equal(t, http.StatusOK, res.StatusCode, "get register status")
	getRegister := decodeJSON[storage.Register](t, res)
	assert.Equal(t, host.ID, getRegister.HostID, "register should reference host")
	assert.Equal(t, "reg-unique", getRegister.UniqueKey, "register should return unique key")

	labelUpdate := map[string]any{"labels": map[string]string{"env": "prod"}}
	res = sendTestRequest(t, app, http.MethodPatch, fmt.Sprintf("/registers/%s", reg.ID), headers, labelUpdate)
	assert.Equal(t, http.StatusOK, res.StatusCode, "update register status")
	updatedRegister := decodeJSON[storage.Register](t, res)
	assert.Equal(t, "prod", updatedRegister.Labels["env"], "register labels should update")

	delPayload := map[string]any{"host_id": host.ID, "payload": map[string]string{}}
	res = sendTestRequest(t, app, http.MethodPost, "/registers", headers, delPayload)
	assert.Equal(t, http.StatusCreated, res.StatusCode, "create register for delete status")
	delReg := decodeJSON[storage.Register](t, res)
	res = sendTestRequest(t, app, http.MethodDelete, fmt.Sprintf("/registers/%s", delReg.ID), headers, nil)
	assert.Equal(t, http.StatusNoContent, res.StatusCode, "delete register status")
	res = sendTestRequest(t, app, http.MethodGet, fmt.Sprintf("/registers/%s", delReg.ID), headers, nil)
	assert.Equal(t, http.StatusNotFound, res.StatusCode, "register should be missing after delete")

	res = sendTestRequest(t, app, http.MethodGet, "/grants", headers, nil)
	assert.Equal(t, http.StatusOK, res.StatusCode, "list grants status")
	grants := decodeJSON[[]storage.Grant](t, res)
	assert.Len(t, grants, 1, "expected one grant")

	res = sendTestRequest(t, app, http.MethodGet, fmt.Sprintf("/grants/%s", grant.ID), headers, nil)
	assert.Equal(t, http.StatusOK, res.StatusCode, "get grant status")
	getGrant := decodeJSON[storage.Grant](t, res)
	assert.Equal(t, reqID, getGrant.RequestID, "grant should reference the request")

	res = sendTestRequest(t, app, http.MethodDelete, fmt.Sprintf("/grants/%s", grant.ID), headers, nil)
	assert.Equal(t, http.StatusNoContent, res.StatusCode, "delete grant status")

	res = sendTestRequest(t, app, http.MethodGet, fmt.Sprintf("/grants/%s", grant.ID), headers, nil)
	assert.Equal(t, http.StatusNotFound, res.StatusCode, "grant should be missing after delete")

	res = sendTestRequest(t, app, http.MethodDelete, fmt.Sprintf("/requests/%s", reqID), headers, nil)
	assert.Equal(t, http.StatusNoContent, res.StatusCode, "delete request status")

	res = sendTestRequest(t, app, http.MethodGet, fmt.Sprintf("/requests/%s", reqID), headers, nil)
	assert.Equal(t, http.StatusNotFound, res.StatusCode, "request should be missing after delete")

	res = sendTestRequest(t, app, http.MethodGet, "/metrics", headers, nil)
	assert.Equal(t, http.StatusOK, res.StatusCode, "metrics status")
	metrics := decodeJSON[map[string]map[string]int64](t, res)
	assert.Contains(t, metrics, "requests", "metrics should include requests")
	assert.Contains(t, metrics, "grants", "metrics should include grants")
	assert.Contains(t, metrics, "registers", "metrics should include registers")
	assert.EqualValues(t, 1, metrics["registers"]["total"], "register count")

	res = sendTestRequest(t, app, http.MethodDelete, fmt.Sprintf("/hosts/%s", host.ID), headers, nil)
	assert.Equal(t, http.StatusNoContent, res.StatusCode, "delete host status")
	res = sendTestRequest(t, app, http.MethodGet, fmt.Sprintf("/hosts/%s", host.ID), headers, nil)
	assert.Equal(t, http.StatusNotFound, res.StatusCode, "host should be missing after delete")
}

func TestSchemaDefinitionsValidation(t *testing.T) {
	t.Parallel()

	app, cleanup := newTestApp(t)
	defer cleanup()

	headers := map[string]string{}

	validSchema := map[string]any{
		"unique_key": "invoice.v1",
		"schema": map[string]any{
			"type":                 "object",
			"additionalProperties": false,
			"properties": map[string]any{
				"name": map[string]any{"type": "string"},
			},
			"required": []string{"name"},
		},
		"labels": map[string]string{
			"family":  "invoice",
			"version": "1",
		},
	}

	res := sendTestRequest(t, app, http.MethodPost, "/schema-definitions", headers, validSchema)
	assert.Equal(t, http.StatusCreated, res.StatusCode, "create schema definition status")
	created := decodeJSON[storage.SchemaDefinition](t, res)
	assert.NotEmpty(t, created.ID, "schema definition should have ID")
	assert.NotEmpty(t, created.Schema, "schema definition should include schema")
	assert.Equal(t, "invoice.v1", created.UniqueKey, "schema definition should persist unique key")
	assert.Equal(t, map[string]string{"family": "invoice", "version": "1"}, created.Labels, "schema definition should persist labels")

	invalidSchema := map[string]any{
		"schema": map[string]any{
			"type": 1,
		},
	}

	res = sendTestRequest(t, app, http.MethodPost, "/schema-definitions", headers, invalidSchema)
	assert.Equal(t, http.StatusBadRequest, res.StatusCode, "invalid schema definition should fail")

	res = sendTestRequest(t, app, http.MethodGet, "/schema-definitions", headers, nil)
	assert.Equal(t, http.StatusOK, res.StatusCode, "list schema definitions status")
	list := decodeJSON[[]storage.SchemaDefinition](t, res)
	if assert.Len(t, list, 1, "expected one schema definition") {
		assert.Equal(t, created.ID, list[0].ID, "listed schema should match created")
		assert.Equal(t, "invoice.v1", list[0].UniqueKey, "listed schema should include unique key")
		assert.Equal(t, map[string]string{"family": "invoice", "version": "1"}, list[0].Labels, "listed schema should include labels")
	}

	updateLabels := map[string]any{"labels": map[string]string{"family": "invoice", "version": "2"}}
	res = sendTestRequest(t, app, http.MethodPatch, fmt.Sprintf("/schema-definitions/%s/labels", created.ID), headers, updateLabels)
	assert.Equal(t, http.StatusOK, res.StatusCode, "update schema definition labels status")
	updated := decodeJSON[storage.SchemaDefinition](t, res)
	assert.Equal(t, map[string]string{"family": "invoice", "version": "2"}, updated.Labels, "updated labels should persist")

	res = sendTestRequest(t, app, http.MethodPost, "/schema-definitions", headers, validSchema)
	assert.Equal(t, http.StatusConflict, res.StatusCode, "duplicate schema definition unique key should fail")
}

func TestRequestSchemaValidation(t *testing.T) {
	t.Parallel()

	app, cleanup := newTestApp(t)
	defer cleanup()

	headers := map[string]string{}

	res := sendTestRequest(t, app, http.MethodPost, "/hosts", headers, map[string]any{
		"labels": map[string]string{"env": "test"},
	})
	assert.Equal(t, http.StatusCreated, res.StatusCode, "create host status")
	host := decodeJSON[storage.Host](t, res)

	defPayload := map[string]any{
		"schema": map[string]any{
			"type": "object",
			"properties": map[string]any{
				"name": map[string]any{"type": "string"},
			},
			"required": []string{"name"},
		},
	}
	res = sendTestRequest(t, app, http.MethodPost, "/schema-definitions", headers, defPayload)
	assert.Equal(t, http.StatusCreated, res.StatusCode, "create schema definition status")
	def := decodeJSON[storage.SchemaDefinition](t, res)

	goodRequest := map[string]any{
		"host_id":                      host.ID,
		"request_schema_definition_id": def.ID,
		"payload": map[string]any{
			"name": "db",
		},
	}
	res = sendTestRequest(t, app, http.MethodPost, "/requests", headers, goodRequest)
	assert.Equal(t, http.StatusCreated, res.StatusCode, "request should pass schema validation")

	badRequest := map[string]any{
		"host_id":                      host.ID,
		"request_schema_definition_id": def.ID,
		"payload": map[string]any{
			"name": 42,
		},
	}
	res = sendTestRequest(t, app, http.MethodPost, "/requests", headers, badRequest)
	assert.Equal(t, http.StatusBadRequest, res.StatusCode, "request should fail schema validation")

	missingSchemaRequest := map[string]any{
		"host_id":                      host.ID,
		"request_schema_definition_id": "missing",
		"payload": map[string]any{
			"name": "db",
		},
	}
	res = sendTestRequest(t, app, http.MethodPost, "/requests", headers, missingSchemaRequest)
	assert.Equal(t, http.StatusBadRequest, res.StatusCode, "request should fail with missing schema id")
}

func TestGrantSchemaValidation(t *testing.T) {
	t.Parallel()

	app, cleanup := newTestApp(t)
	defer cleanup()

	headers := map[string]string{}

	res := sendTestRequest(t, app, http.MethodPost, "/hosts", headers, map[string]any{
		"labels": map[string]string{"env": "test"},
	})
	assert.Equal(t, http.StatusCreated, res.StatusCode, "create host status")
	host := decodeJSON[storage.Host](t, res)

	defPayload := map[string]any{
		"schema": map[string]any{
			"type": "object",
			"properties": map[string]any{
				"detail": map[string]any{"type": "string"},
			},
			"required": []string{"detail"},
		},
	}
	res = sendTestRequest(t, app, http.MethodPost, "/schema-definitions", headers, defPayload)
	assert.Equal(t, http.StatusCreated, res.StatusCode, "create schema definition status")
	def := decodeJSON[storage.SchemaDefinition](t, res)

	reqPayload := map[string]any{
		"host_id":                    host.ID,
		"grant_schema_definition_id": def.ID,
		"payload":                    map[string]any{},
	}
	res = sendTestRequest(t, app, http.MethodPost, "/requests", headers, reqPayload)
	assert.Equal(t, http.StatusCreated, res.StatusCode, "create request status")
	req := decodeJSON[storage.Request](t, res)

	goodGrant := map[string]any{
		"request_id":      req.ID,
		"request_version": req.Version,
		"payload": map[string]any{
			"detail": "ok",
		},
	}
	res = sendTestRequest(t, app, http.MethodPost, "/grants", headers, goodGrant)
	assert.Equal(t, http.StatusCreated, res.StatusCode, "grant should pass schema validation")

	badGrant := map[string]any{
		"request_id":      req.ID,
		"request_version": req.Version,
		"payload": map[string]any{
			"detail": 123,
		},
	}
	res = sendTestRequest(t, app, http.MethodPost, "/grants", headers, badGrant)
	assert.Equal(t, http.StatusBadRequest, res.StatusCode, "grant should fail schema validation")
}

func TestRequestHandlerListNoFilters(t *testing.T) {
	t.Parallel()

	app, cleanup := newTestApp(t)
	defer cleanup()

	const namespaceHeader = "cli-user"
	headers := map[string]string{"REMOTE_USER": namespaceHeader}

	hostPayload := map[string]any{"labels": map[string]string{"env": "test"}}
	res := sendTestRequest(t, app, http.MethodPost, "/hosts", headers, hostPayload)
	assert.Equal(t, http.StatusCreated, res.StatusCode, "create host status")
	host := decodeJSON[storage.Host](t, res)

	reqPayload := map[string]any{
		"host_id": host.ID,
		"payload": map[string]string{"name": "no-filter"},
	}
	res = sendTestRequest(t, app, http.MethodPost, "/requests", headers, reqPayload)
	assert.Equal(t, http.StatusCreated, res.StatusCode, "create request status")
	created := decodeJSON[storage.Request](t, res)

	res = sendTestRequest(t, app, http.MethodGet, "/requests", headers, nil)
	assert.Equal(t, http.StatusOK, res.StatusCode, "list requests status without filters")
	var reqList []storage.Request
	assert.NoError(t, json.NewDecoder(res.Body).Decode(&reqList), "decode requests list")
	assert.Len(t, reqList, 1, "should return created request even without has_grant")
	assert.Equal(t, created.ID, reqList[0].ID, "listed request ID should match created one")
}

func TestRequestGrantField(t *testing.T) {
	t.Parallel()

	app, cleanup := newTestApp(t)
	defer cleanup()

	headers := map[string]string{"REMOTE_USER": "grant-field"}

	// ensure the host exists before creating the request
	hostPayload := map[string]any{"labels": map[string]string{}}
	res := sendTestRequest(t, app, http.MethodPost, "/hosts", headers, hostPayload)
	assert.Equal(t, http.StatusCreated, res.StatusCode, "create host status")
	host := decodeJSON[storage.Host](t, res)

	reqPayload := map[string]any{
		"host_id": host.ID,
		"payload": map[string]string{"purpose": "grant-test"},
	}
	res = sendTestRequest(t, app, http.MethodPost, "/requests", headers, reqPayload)
	assert.Equal(t, http.StatusCreated, res.StatusCode, "create request status")
	created := decodeJSON[storage.Request](t, res)
	reqID := created.ID

	res = sendTestRequest(t, app, http.MethodGet, fmt.Sprintf("/requests/%s", reqID), headers, nil)
	assert.Equal(t, http.StatusOK, res.StatusCode, "get request status")
	prereq := decodeJSON[map[string]any](t, res)
	grantValue, ok := prereq["grant"]
	assert.True(t, ok, "grant field should be present")
	assert.Nil(t, grantValue, "grant should be null before being applied")

	grantPayload := map[string]any{
		"request_id":      reqID,
		"request_version": 1,
		"payload":         map[string]string{"detail": "payload"},
	}
	res = sendTestRequest(t, app, http.MethodPost, "/grants", headers, grantPayload)
	assert.Equal(t, http.StatusCreated, res.StatusCode, "create grant status")

	res = sendTestRequest(t, app, http.MethodGet, fmt.Sprintf("/requests/%s", reqID), headers, nil)
	assert.Equal(t, http.StatusOK, res.StatusCode, "get request after grant")
	applied := decodeJSON[map[string]any](t, res)
	grantValue, ok = applied["grant"]
	assert.True(t, ok, "grant field should still be present")
	grantPayloadValue, ok := grantValue.(map[string]any)
	assert.True(t, ok, "grant should be an object")
	if grantIDValue, ok := grantPayloadValue["grant_id"].(string); assert.True(t, ok, "grant should include grant_id") {
		assert.NotEmpty(t, grantIDValue, "grant_id should not be empty")
	}
	payloadValue, ok := grantPayloadValue["payload"].(map[string]any)
	assert.True(t, ok, "grant.payload should be an object")
	assert.Equal(t, "payload", payloadValue["detail"], "grant payload detail")
}

func TestRequestHandlerListWithFilters(t *testing.T) {
	t.Parallel()

	app, cleanup := newTestApp(t)
	defer cleanup()

	headers := map[string]string{"REMOTE_USER": "filter-user"}
	hostPayload := map[string]any{"labels": map[string]string{"env": "filter"}}
	res := sendTestRequest(t, app, http.MethodPost, "/hosts", headers, hostPayload)
	assert.Equal(t, http.StatusCreated, res.StatusCode, "create host status")
	host := decodeJSON[storage.Host](t, res)

	reqPayload := map[string]any{
		"host_id": host.ID,
		"payload": map[string]string{"name": "filtered"},
		"labels":  map[string]string{"env": "filter", "team": "ops"},
	}
	res = sendTestRequest(t, app, http.MethodPost, "/requests", headers, reqPayload)
	assert.Equal(t, http.StatusCreated, res.StatusCode, "create request status")

	otherHostPayload := map[string]any{"labels": map[string]string{"env": "other"}}
	res = sendTestRequest(t, app, http.MethodPost, "/hosts", headers, otherHostPayload)
	assert.Equal(t, http.StatusCreated, res.StatusCode, "create host status for host label filter")
	otherHost := decodeJSON[storage.Host](t, res)

	otherHostReqPayload := map[string]any{
		"host_id": otherHost.ID,
		"payload": map[string]string{"name": "host-filtered"},
		"labels":  map[string]string{"env": "filter", "team": "ops"},
	}
	res = sendTestRequest(t, app, http.MethodPost, "/requests", headers, otherHostReqPayload)
	assert.Equal(t, http.StatusCreated, res.StatusCode, "create request status for host label filter")

	otherPayload := map[string]any{
		"host_id": host.ID,
		"payload": map[string]string{"name": "other"},
		"labels":  map[string]string{"env": "other", "team": "ops"},
	}
	res = sendTestRequest(t, app, http.MethodPost, "/requests", headers, otherPayload)
	assert.Equal(t, http.StatusCreated, res.StatusCode, "create request status for non-matching label")

	res = sendTestRequest(t, app, http.MethodGet, "/requests?has_grant=false&label=env=filter", headers, nil)
	assert.Equal(t, http.StatusOK, res.StatusCode, "filtered list should succeed")
	var reqList []storage.Request
	assert.NoError(t, json.NewDecoder(res.Body).Decode(&reqList), "decode requests list")
	assert.Len(t, reqList, 2, "should return filtered requests")

	res = sendTestRequest(t, app, http.MethodGet, "/requests?has_grant=false&label=env=filter&label=team=ops", headers, nil)
	assert.Equal(t, http.StatusOK, res.StatusCode, "multi-label filtered list should succeed")
	reqList = nil
	assert.NoError(t, json.NewDecoder(res.Body).Decode(&reqList), "decode requests list with multi-label filter")
	assert.Len(t, reqList, 2, "should return requests matching all labels")

	res = sendTestRequest(t, app, http.MethodGet, "/requests?has_grant=false&label=env=filter&label=team=dev", headers, nil)
	assert.Equal(t, http.StatusOK, res.StatusCode, "multi-label filtered list should succeed")
	reqList = nil
	assert.NoError(t, json.NewDecoder(res.Body).Decode(&reqList), "decode requests list with mismatched label filter")
	assert.Len(t, reqList, 0, "should exclude requests missing any label")

	res = sendTestRequest(t, app, http.MethodGet, "/requests?host_label=env=filter", headers, nil)
	assert.Equal(t, http.StatusOK, res.StatusCode, "host label filtered list should succeed")
	reqList = nil
	assert.NoError(t, json.NewDecoder(res.Body).Decode(&reqList), "decode requests list with host label filter")
	assert.Len(t, reqList, 2, "should return requests matching host label filter")
	for _, req := range reqList {
		assert.NotEqual(t, otherHost.ID, req.HostID, "host label filter should exclude non-matching hosts")
	}
}

func TestRegisterHandlerListWithFilters(t *testing.T) {
	t.Parallel()

	app, cleanup := newTestApp(t)
	defer cleanup()

	headers := map[string]string{"REMOTE_USER": "register-filter"}
	hostPayload := map[string]any{"labels": map[string]string{"env": "filter"}}
	res := sendTestRequest(t, app, http.MethodPost, "/hosts", headers, hostPayload)
	assert.Equal(t, http.StatusCreated, res.StatusCode, "create host status")
	host := decodeJSON[storage.Host](t, res)

	regPayload := map[string]any{
		"host_id": host.ID,
		"payload": map[string]string{"name": "filtered"},
		"labels":  map[string]string{"env": "filter", "team": "ops"},
	}
	res = sendTestRequest(t, app, http.MethodPost, "/registers", headers, regPayload)
	assert.Equal(t, http.StatusCreated, res.StatusCode, "create register status")

	otherHostPayload := map[string]any{"labels": map[string]string{"env": "other"}}
	res = sendTestRequest(t, app, http.MethodPost, "/hosts", headers, otherHostPayload)
	assert.Equal(t, http.StatusCreated, res.StatusCode, "create host status for host label filter")
	otherHost := decodeJSON[storage.Host](t, res)

	otherHostRegPayload := map[string]any{
		"host_id": otherHost.ID,
		"payload": map[string]string{"name": "host-filtered"},
		"labels":  map[string]string{"env": "filter", "team": "ops"},
	}
	res = sendTestRequest(t, app, http.MethodPost, "/registers", headers, otherHostRegPayload)
	assert.Equal(t, http.StatusCreated, res.StatusCode, "create register status for host label filter")

	otherPayload := map[string]any{
		"host_id": host.ID,
		"payload": map[string]string{"name": "other"},
		"labels":  map[string]string{"env": "other", "team": "ops"},
	}
	res = sendTestRequest(t, app, http.MethodPost, "/registers", headers, otherPayload)
	assert.Equal(t, http.StatusCreated, res.StatusCode, "create register status for non-matching label")

	res = sendTestRequest(t, app, http.MethodGet, "/registers?label=env=filter", headers, nil)
	assert.Equal(t, http.StatusOK, res.StatusCode, "filtered list should succeed")
	var regList []storage.Register
	assert.NoError(t, json.NewDecoder(res.Body).Decode(&regList), "decode registers list")
	assert.Len(t, regList, 2, "should return filtered registers")

	res = sendTestRequest(t, app, http.MethodGet, "/registers?label=env=filter&label=team=ops", headers, nil)
	assert.Equal(t, http.StatusOK, res.StatusCode, "multi-label filtered list should succeed")
	regList = nil
	assert.NoError(t, json.NewDecoder(res.Body).Decode(&regList), "decode registers list with multi-label filter")
	assert.Len(t, regList, 2, "should return registers matching all labels")

	res = sendTestRequest(t, app, http.MethodGet, "/registers?label=env=filter&label=team=dev", headers, nil)
	assert.Equal(t, http.StatusOK, res.StatusCode, "multi-label filtered list should succeed")
	regList = nil
	assert.NoError(t, json.NewDecoder(res.Body).Decode(&regList), "decode registers list with mismatched label filter")
	assert.Len(t, regList, 0, "should exclude registers missing any label")

	res = sendTestRequest(t, app, http.MethodGet, "/registers?host_label=env=filter", headers, nil)
	assert.Equal(t, http.StatusOK, res.StatusCode, "host label filtered list should succeed")
	regList = nil
	assert.NoError(t, json.NewDecoder(res.Body).Decode(&regList), "decode registers list with host label filter")
	assert.Len(t, regList, 2, "should return registers matching host label filter")
	for _, reg := range regList {
		assert.NotEqual(t, otherHost.ID, reg.HostID, "host label filter should exclude non-matching hosts")
	}
}

func TestRequestHandlerListInvalidLabelFilter(t *testing.T) {
	t.Parallel()

	app, cleanup := newTestApp(t)
	defer cleanup()

	headers := map[string]string{"REMOTE_USER": "label-error"}
	res := sendTestRequest(t, app, http.MethodGet, "/requests?label=badfilter", headers, nil)
	assert.Equal(t, http.StatusBadRequest, res.StatusCode, "invalid label filter should fail")
}

func TestRequestHandlerListInvalidHostLabelFilter(t *testing.T) {
	t.Parallel()

	app, cleanup := newTestApp(t)
	defer cleanup()

	headers := map[string]string{"REMOTE_USER": "host-label-error"}
	res := sendTestRequest(t, app, http.MethodGet, "/requests?host_label=badfilter", headers, nil)
	assert.Equal(t, http.StatusBadRequest, res.StatusCode, "invalid host_label filter should fail")
}

func TestRequestHandlerListInvalidHasGrant(t *testing.T) {
	t.Parallel()

	app, cleanup := newTestApp(t)
	defer cleanup()

	headers := map[string]string{"REMOTE_USER": "grant-error"}
	res := sendTestRequest(t, app, http.MethodGet, "/requests?has_grant=notbool", headers, nil)
	assert.Equal(t, http.StatusBadRequest, res.StatusCode, "invalid has_grant should fail")
}

func TestHandlersRejectInvalidJSON(t *testing.T) {
	t.Parallel()

	app, cleanup := newTestApp(t)
	defer cleanup()

	headers := map[string]string{"REMOTE_USER": "invalid-json"}
	invalid := []byte("{invalid")

	res := sendRawTestRequest(t, app, http.MethodPost, "/hosts", headers, invalid)
	assert.Equal(t, http.StatusBadRequest, res.StatusCode, "host handler should reject bad json")

	res = sendRawTestRequest(t, app, http.MethodPost, "/requests", headers, invalid)
	assert.Equal(t, http.StatusBadRequest, res.StatusCode, "request handler should reject bad json")

	res = sendRawTestRequest(t, app, http.MethodPost, "/registers", headers, invalid)
	assert.Equal(t, http.StatusBadRequest, res.StatusCode, "register handler should reject bad json")

	res = sendRawTestRequest(t, app, http.MethodPost, "/grants", headers, invalid)
	assert.Equal(t, http.StatusBadRequest, res.StatusCode, "grant handler should reject bad json")
}

func TestGrantHandlerMissingFields(t *testing.T) {
	t.Parallel()

	app, cleanup := newTestApp(t)
	defer cleanup()

	headers := map[string]string{"REMOTE_USER": "grant-missing"}
	res := sendTestRequest(t, app, http.MethodPost, "/grants", headers, map[string]any{
		"payload": map[string]string{"detail": "value"},
	})
	assert.Equal(t, http.StatusBadRequest, res.StatusCode, "grant handler should require request_id")

	res = sendTestRequest(t, app, http.MethodPost, "/grants", headers, map[string]any{
		"request_id": "missing",
	})
	assert.Equal(t, http.StatusBadRequest, res.StatusCode, "grant handler should require request_version")

	res = sendTestRequest(t, app, http.MethodPost, "/grants", headers, map[string]any{
		"request_id":      "missing",
		"request_version": 1,
	})
	assert.Equal(t, http.StatusBadRequest, res.StatusCode, "grant handler should reject unknown request even when payload is omitted")
}

func TestHandlersRejectEmptyLabelUpdates(t *testing.T) {
	t.Parallel()

	app, cleanup := newTestApp(t)
	defer cleanup()

	headers := map[string]string{"REMOTE_USER": "label-validator"}
	hostPayload := map[string]any{"labels": map[string]string{"env": "test"}}
	res := sendTestRequest(t, app, http.MethodPost, "/hosts", headers, hostPayload)
	assert.Equal(t, http.StatusCreated, res.StatusCode, "create host")
	host := decodeJSON[storage.Host](t, res)

	reqPayload := map[string]any{"host_id": host.ID, "payload": map[string]string{"name": "label"}}
	res = sendTestRequest(t, app, http.MethodPost, "/requests", headers, reqPayload)
	assert.Equal(t, http.StatusCreated, res.StatusCode, "create request")
	req := decodeJSON[storage.Request](t, res)

	regPayload := map[string]any{"host_id": host.ID, "payload": map[string]string{"ip": "1.1.1.1"}}
	res = sendTestRequest(t, app, http.MethodPost, "/registers", headers, regPayload)
	assert.Equal(t, http.StatusCreated, res.StatusCode, "create register")
	reg := decodeJSON[storage.Register](t, res)

	emptyBody := map[string]any{}
	res = sendTestRequest(t, app, http.MethodPatch, fmt.Sprintf("/hosts/%s/labels", host.ID), headers, emptyBody)
	assert.Equal(t, http.StatusBadRequest, res.StatusCode, "host update should require labels")

	res = sendTestRequest(t, app, http.MethodPatch, fmt.Sprintf("/requests/%s", req.ID), headers, emptyBody)
	assert.Equal(t, http.StatusBadRequest, res.StatusCode, "request update should require labels")

	res = sendTestRequest(t, app, http.MethodPatch, fmt.Sprintf("/registers/%s", reg.ID), headers, emptyBody)
	assert.Equal(t, http.StatusBadRequest, res.StatusCode, "register update should require labels")
}

func TestMissingResourcesReturnNotFound(t *testing.T) {
	t.Parallel()

	app, cleanup := newTestApp(t)
	defer cleanup()

	headers := map[string]string{"REMOTE_USER": "missing-resource"}

	res := sendTestRequest(t, app, http.MethodGet, "/hosts/unknown", headers, nil)
	assert.Equal(t, http.StatusNotFound, res.StatusCode, "missing host get should 404")
	res = sendTestRequest(t, app, http.MethodDelete, "/hosts/unknown", headers, nil)
	assert.Equal(t, http.StatusNotFound, res.StatusCode, "missing host delete should 404")

	res = sendTestRequest(t, app, http.MethodGet, "/registers/unknown", headers, nil)
	assert.Equal(t, http.StatusNotFound, res.StatusCode, "missing register get should 404")
	res = sendTestRequest(t, app, http.MethodDelete, "/registers/unknown", headers, nil)
	assert.Equal(t, http.StatusNotFound, res.StatusCode, "missing register delete should 404")
	res = sendTestRequest(t, app, http.MethodPatch, "/registers/unknown", headers, map[string]any{"labels": map[string]string{"env": "x"}})
	assert.Equal(t, http.StatusNotFound, res.StatusCode, "missing register update should 404")

	res = sendTestRequest(t, app, http.MethodGet, "/requests/unknown", headers, nil)
	assert.Equal(t, http.StatusNotFound, res.StatusCode, "missing request get should 404")
	res = sendTestRequest(t, app, http.MethodDelete, "/requests/unknown", headers, nil)
	assert.Equal(t, http.StatusNotFound, res.StatusCode, "missing request delete should 404")
	res = sendTestRequest(t, app, http.MethodPatch, "/requests/unknown", headers, map[string]any{"labels": map[string]string{"env": "x"}})
	assert.Equal(t, http.StatusNotFound, res.StatusCode, "missing request update should 404")

	res = sendTestRequest(t, app, http.MethodDelete, "/grants/unknown", headers, nil)
	assert.Equal(t, http.StatusNotFound, res.StatusCode, "missing grant delete should 404")
	res = sendTestRequest(t, app, http.MethodGet, "/grants/unknown", headers, nil)
	assert.Equal(t, http.StatusNotFound, res.StatusCode, "missing grant get should 404")
	res = sendTestRequest(t, app, http.MethodPatch, "/grants/unknown", headers, map[string]any{"request_version": 1, "payload": map[string]any{"x": "y"}})
	assert.Equal(t, http.StatusNotFound, res.StatusCode, "missing grant update should 404")
}

func TestHandlersReturnServiceUnavailableWhenStoreClosed(t *testing.T) {
	t.Parallel()

	cfg := config.Config{Database: t.TempDir()}
	srv, err := New(context.Background(), cfg)
	require.NoError(t, err)
	defer func() {
		if err := srv.Close(); err != nil {
			t.Errorf("close server: %v", err)
		}
	}()

	closedStore, err := srv.nsStore.StoreFor(context.Background(), store.DefaultNamespace)
	require.NoError(t, err)
	require.NoError(t, closedStore.Close())

	app := fiber.New(fiber.Config{DisableStartupMessage: true})
	app.Use(requestLoggingMiddleware())
	app.Use(func(c *fiber.Ctx) error {
		c.Locals(storeCtxKey, closedStore)
		c.Locals(namespaceCtxKey, store.DefaultNamespace)
		return c.Next()
	})
	registerHostRoutes(app)
	registerRequestRoutes(app)
	registerRegisterRoutes(app)
	registerGrantRoutes(app)

	headers := map[string]string{"REMOTE_USER": "cli-user"}
	scenarios := []struct {
		method string
		path   string
		body   any
	}{
		{http.MethodPost, "/hosts", map[string]any{"labels": map[string]string{"env": "x"}}},
		{http.MethodGet, "/hosts", nil},
		{http.MethodGet, "/hosts/any", nil},
		{http.MethodPatch, "/hosts/any/labels", map[string]any{"labels": map[string]string{"env": "x"}}},
		{http.MethodDelete, "/hosts/any", nil},
		{http.MethodPost, "/requests", map[string]any{"host_id": "any"}},
		{http.MethodGet, "/requests", nil},
		{http.MethodGet, "/requests/any", nil},
		{http.MethodPatch, "/requests/any", map[string]any{"payload": map[string]any{"x": "y"}}},
		{http.MethodDelete, "/requests/any", nil},
		{http.MethodPost, "/registers", map[string]any{"host_id": "any"}},
		{http.MethodGet, "/registers", nil},
		{http.MethodGet, "/registers/any", nil},
		{http.MethodPatch, "/registers/any", map[string]any{"labels": map[string]string{"env": "x"}}},
		{http.MethodDelete, "/registers/any", nil},
		{http.MethodPost, "/grants", map[string]any{"request_id": "any", "request_version": 1, "payload": map[string]string{"x": "y"}}},
		{http.MethodGet, "/grants", nil},
		{http.MethodGet, "/grants/any", nil},
		{http.MethodPatch, "/grants/any", map[string]any{"request_version": 1, "payload": map[string]any{"x": "y"}}},
		{http.MethodDelete, "/grants/any", nil},
	}

	for _, scenario := range scenarios {
		res := sendTestRequest(t, app, scenario.method, scenario.path, headers, scenario.body)
		assert.Equal(t, http.StatusServiceUnavailable, res.StatusCode, "%s %s should return 503 when store closed", scenario.method, scenario.path)
	}
}

func TestRegisterHandlerListInvalidLabelFilter(t *testing.T) {
	t.Parallel()

	app, cleanup := newTestApp(t)
	defer cleanup()

	headers := map[string]string{"REMOTE_USER": "register-filter"}
	res := sendTestRequest(t, app, http.MethodGet, "/registers?label=badfilter", headers, nil)
	assert.Equal(t, http.StatusBadRequest, res.StatusCode, "invalid register label filter should fail")
}

func TestRegisterHandlerListInvalidHostLabelFilter(t *testing.T) {
	t.Parallel()

	app, cleanup := newTestApp(t)
	defer cleanup()

	headers := map[string]string{"REMOTE_USER": "register-host-filter"}
	res := sendTestRequest(t, app, http.MethodGet, "/registers?host_label=badfilter", headers, nil)
	assert.Equal(t, http.StatusBadRequest, res.StatusCode, "invalid register host_label filter should fail")
}

func TestIndexHandler(t *testing.T) {
	t.Parallel()

	cfg := config.Config{Database: t.TempDir()}
	srv, err := New(context.Background(), cfg)
	require.NoError(t, err, "New() should succeed")
	defer func() {
		if err := srv.Close(); err != nil {
			t.Errorf("close server: %v", err)
		}
	}()

	app := fiber.New(fiber.Config{DisableStartupMessage: true})
	app.Use(requestLoggingMiddleware())
	app.Use(srv.namespaceMiddleware())
	app.Get("/index.html", srv.handleIndex)

	headers := map[string]string{"REMOTE_USER": "cli-user"}
	res := sendTestRequest(t, app, http.MethodGet, "/index.html", headers, nil)
	assert.Equal(t, http.StatusOK, res.StatusCode, "index handler should render page")
}

func TestRegisterDetailPageAndIndexLink(t *testing.T) {
	t.Parallel()

	app, cleanup := newTestApp(t)
	defer cleanup()

	headers := map[string]string{"REMOTE_USER": "register-page"}
	hostRes := sendTestRequest(t, app, http.MethodPost, "/hosts", headers, map[string]any{
		"labels": map[string]string{"env": "test"},
	})
	require.Equal(t, http.StatusCreated, hostRes.StatusCode)
	host := decodeJSON[storage.Host](t, hostRes)

	registerRes := sendTestRequest(t, app, http.MethodPost, "/registers", headers, map[string]any{
		"host_id":    host.ID,
		"mutable":    true,
		"payload":    map[string]any{"name": "web"},
		"labels":     map[string]string{"role": "db"},
		"unique_key": "register:page:test",
	})
	require.Equal(t, http.StatusCreated, registerRes.StatusCode)
	register := decodeJSON[storage.Register](t, registerRes)

	patchRes := sendTestRequest(t, app, http.MethodPatch, fmt.Sprintf("/registers/%s", register.ID), headers, map[string]any{
		"payload": map[string]any{"name": "api"},
	})
	require.Equal(t, http.StatusOK, patchRes.StatusCode)

	indexRes := sendTestRequest(t, app, http.MethodGet, "/index.html", headers, nil)
	require.Equal(t, http.StatusOK, indexRes.StatusCode)
	indexBody, err := io.ReadAll(indexRes.Body)
	require.NoError(t, err)
	assert.Contains(t, string(indexBody), fmt.Sprintf("/register.html?id=%s", register.ID))

	detailRes := sendTestRequest(t, app, http.MethodGet, fmt.Sprintf("/register.html?id=%s", register.ID), headers, nil)
	require.Equal(t, http.StatusOK, detailRes.StatusCode)
	detailBody, err := io.ReadAll(detailRes.Body)
	require.NoError(t, err)
	assert.Contains(t, string(detailBody), register.ID)
	assert.Contains(t, string(detailBody), "name")
	assert.Contains(t, string(detailBody), "api")
	assert.Contains(t, string(detailBody), "payload_updated")
}

func TestRequestAndGrantDetailPagesAndCrossLinks(t *testing.T) {
	t.Parallel()

	app, cleanup := newTestApp(t)
	defer cleanup()

	headers := map[string]string{"REMOTE_USER": "request-grant-page"}
	hostRes := sendTestRequest(t, app, http.MethodPost, "/hosts", headers, map[string]any{
		"labels": map[string]string{"env": "test"},
	})
	require.Equal(t, http.StatusCreated, hostRes.StatusCode)
	host := decodeJSON[storage.Host](t, hostRes)

	requestRes := sendTestRequest(t, app, http.MethodPost, "/requests", headers, map[string]any{
		"host_id":    host.ID,
		"payload":    map[string]any{"kind": "db"},
		"labels":     map[string]string{"team": "ops"},
		"unique_key": "request:page:test",
	})
	require.Equal(t, http.StatusCreated, requestRes.StatusCode)
	request := decodeJSON[storage.Request](t, requestRes)

	grantRes := sendTestRequest(t, app, http.MethodPost, "/grants", headers, map[string]any{
		"request_id":      request.ID,
		"request_version": request.Version,
		"payload":         map[string]any{"permit": true},
	})
	require.Equal(t, http.StatusCreated, grantRes.StatusCode)
	grant := decodeJSON[storage.Grant](t, grantRes)

	indexRes := sendTestRequest(t, app, http.MethodGet, "/index.html", headers, nil)
	require.Equal(t, http.StatusOK, indexRes.StatusCode)
	indexBody, err := io.ReadAll(indexRes.Body)
	require.NoError(t, err)
	assert.Contains(t, string(indexBody), fmt.Sprintf("/request.html?id=%s", request.ID))
	assert.Contains(t, string(indexBody), fmt.Sprintf("/grant.html?id=%s", grant.ID))

	requestDetailRes := sendTestRequest(t, app, http.MethodGet, fmt.Sprintf("/request.html?id=%s", request.ID), headers, nil)
	require.Equal(t, http.StatusOK, requestDetailRes.StatusCode)
	requestDetailBody, err := io.ReadAll(requestDetailRes.Body)
	require.NoError(t, err)
	assert.Contains(t, string(requestDetailBody), request.ID)
	assert.Contains(t, string(requestDetailBody), "kind")
	assert.Contains(t, string(requestDetailBody), "db")
	assert.Contains(t, string(requestDetailBody), fmt.Sprintf("/grant.html?id=%s", grant.ID))

	grantDetailRes := sendTestRequest(t, app, http.MethodGet, fmt.Sprintf("/grant.html?id=%s", grant.ID), headers, nil)
	require.Equal(t, http.StatusOK, grantDetailRes.StatusCode)
	grantDetailBody, err := io.ReadAll(grantDetailRes.Body)
	require.NoError(t, err)
	assert.Contains(t, string(grantDetailBody), grant.ID)
	assert.Contains(t, string(grantDetailBody), "permit")
	assert.Contains(t, string(grantDetailBody), "true")
	assert.Contains(t, string(grantDetailBody), fmt.Sprintf("/request.html?id=%s", request.ID))
}

func TestSchemaDetailPageAndIndexLink(t *testing.T) {
	t.Parallel()

	app, cleanup := newTestApp(t)
	defer cleanup()

	headers := map[string]string{"REMOTE_USER": "schema-page"}
	defRes := sendTestRequest(t, app, http.MethodPost, "/schema-definitions", headers, map[string]any{
		"unique_key": "schema:detail:test",
		"schema": map[string]any{
			"type": "object",
			"properties": map[string]any{
				"name": map[string]any{"type": "string"},
			},
		},
		"labels": map[string]string{"team": "ops"},
	})
	require.Equal(t, http.StatusCreated, defRes.StatusCode)
	def := decodeJSON[storage.SchemaDefinition](t, defRes)

	indexRes := sendTestRequest(t, app, http.MethodGet, "/index.html", headers, nil)
	require.Equal(t, http.StatusOK, indexRes.StatusCode)
	indexBody, err := io.ReadAll(indexRes.Body)
	require.NoError(t, err)
	assert.Contains(t, string(indexBody), fmt.Sprintf("/schema.html?id=%s", def.ID))

	detailRes := sendTestRequest(t, app, http.MethodGet, fmt.Sprintf("/schema.html?id=%s", def.ID), headers, nil)
	require.Equal(t, http.StatusOK, detailRes.StatusCode)
	detailBody, err := io.ReadAll(detailRes.Body)
	require.NoError(t, err)
	assert.Contains(t, string(detailBody), def.ID)
	assert.Contains(t, string(detailBody), "schema:detail:test")
	assert.Contains(t, string(detailBody), "name")
	assert.Contains(t, string(detailBody), "string")
}

func TestRootRedirectsToIndex(t *testing.T) {
	t.Parallel()

	cfg := config.Config{Database: t.TempDir()}
	srv, err := New(context.Background(), cfg)
	require.NoError(t, err, "New() should succeed")
	defer func() {
		if err := srv.Close(); err != nil {
			t.Errorf("close server: %v", err)
		}
	}()

	app := fiber.New(fiber.Config{DisableStartupMessage: true})
	app.Get("/", srv.handleRoot)
	app.Get("/index.html", srv.handleIndex)

	headers := map[string]string{"REMOTE_USER": "cli-user"}
	res := sendTestRequest(t, app, http.MethodGet, "/", headers, nil)
	assert.Equal(t, http.StatusFound, res.StatusCode, "root should redirect to index")
	assert.Equal(t, "/index.html", res.Header.Get(fiber.HeaderLocation))
}

func TestWaterCSSServedFromStaticRoute(t *testing.T) {
	t.Parallel()

	cfg := config.Config{Database: t.TempDir()}
	srv, err := New(context.Background(), cfg)
	require.NoError(t, err, "New() should succeed")
	defer func() {
		if err := srv.Close(); err != nil {
			t.Errorf("close server: %v", err)
		}
	}()

	app := fiber.New(fiber.Config{DisableStartupMessage: true})
	app.Get("/static/water.min.css", srv.handleWaterCSS)

	res := sendTestRequest(t, app, http.MethodGet, "/static/water.min.css", nil, nil)
	assert.Equal(t, http.StatusOK, res.StatusCode, "water.css should be served")
	assert.True(t, strings.HasPrefix(res.Header.Get("Content-Type"), "text/css"), "water.css content type should be css")
}

func TestCreateRequestMissingHostReturnsBadRequest(t *testing.T) {
	t.Parallel()

	app, cleanup := newTestApp(t)
	defer cleanup()

	headers := map[string]string{"REMOTE_USER": "missing-host-request"}
	payload := map[string]any{
		"host_id": "absent-host",
		"payload": map[string]any{"name": "invalid"},
	}
	res := sendTestRequest(t, app, http.MethodPost, "/requests", headers, payload)
	assert.Equal(t, http.StatusBadRequest, res.StatusCode, "missing host should fail with 400")
}

func TestCreateRegisterMissingHostReturnsBadRequest(t *testing.T) {
	t.Parallel()

	app, cleanup := newTestApp(t)
	defer cleanup()

	headers := map[string]string{"REMOTE_USER": "missing-host-register"}
	payload := map[string]any{"id": "reg-bad", "host_id": "absent-host"}
	res := sendTestRequest(t, app, http.MethodPost, "/registers", headers, payload)
	assert.Equal(t, http.StatusBadRequest, res.StatusCode, "missing host should fail with 400")
}

func TestNamespaceValidationMiddleware(t *testing.T) {
	t.Parallel()

	cfg := config.Config{Database: t.TempDir()}
	srv, err := New(context.Background(), cfg)
	assert.NoError(t, err, "initialize server")
	defer func() {
		if err := srv.nsStore.Close(); err != nil {
			t.Errorf("close namespace store: %v", err)
		}
	}()

	app := fiber.New(fiber.Config{DisableStartupMessage: true})
	app.Use(srv.namespaceMiddleware())
	app.Get("/probe", func(c *fiber.Ctx) error {
		return c.Status(http.StatusOK).JSON(map[string]string{"status": "ok"})
	})

	headers := map[string]string{"REMOTE_USER": "bad space"}
	res := sendTestRequest(t, app, http.MethodGet, "/probe", headers, nil)
	assert.Equal(t, http.StatusBadRequest, res.StatusCode, "invalid namespace should be rejected")
}

func generateTestCertAndKey(t *testing.T, dir string) (certPath, keyPath string) {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	template := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{
			Organization: []string{"Grantory Test"},
		},
		NotBefore: time.Now().Add(-1 * time.Hour),
		NotAfter:  time.Now().Add(24 * time.Hour),
		KeyUsage:  x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}

	derBytes, err := x509.CreateCertificate(rand.Reader, &template, &template, &priv.PublicKey, priv)
	require.NoError(t, err)

	certPath = filepath.Join(dir, "cert.pem")
	certOut, err := os.Create(certPath)
	require.NoError(t, err)
	require.NoError(t, pem.Encode(certOut, &pem.Block{Type: "CERTIFICATE", Bytes: derBytes}))
	require.NoError(t, certOut.Close())

	keyPath = filepath.Join(dir, "key.pem")
	keyOut, err := os.OpenFile(keyPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	require.NoError(t, err)
	privBytes, err := x509.MarshalPKCS8PrivateKey(priv)
	require.NoError(t, err)
	require.NoError(t, pem.Encode(keyOut, &pem.Block{Type: "PRIVATE KEY", Bytes: privBytes}))
	require.NoError(t, keyOut.Close())

	return certPath, keyPath
}

func TestBuildProxyClient_FailFast(t *testing.T) {
	t.Run("non-existent RaftCAFile", func(t *testing.T) {
		cfg := config.Config{
			RaftCAFile: "/non/existent/ca.pem",
		}
		client, err := buildProxyClient(cfg)
		require.Error(t, err)
		assert.Nil(t, client)
		assert.Contains(t, err.Error(), "read raft CA file")
	})

	t.Run("invalid PEM in RaftCAFile", func(t *testing.T) {
		dir := t.TempDir()
		invalidCA := filepath.Join(dir, "invalid-ca.pem")
		require.NoError(t, os.WriteFile(invalidCA, []byte("NOT-A-PEM-FILE"), 0o644))

		cfg := config.Config{
			RaftCAFile: invalidCA,
		}
		client, err := buildProxyClient(cfg)
		require.Error(t, err)
		assert.Nil(t, client)
		assert.Contains(t, err.Error(), "failed to append certs from raft CA file")
	})

	t.Run("non-existent TLSCert", func(t *testing.T) {
		cfg := config.Config{
			TLSCert: "/non/existent/tls.crt",
		}
		client, err := buildProxyClient(cfg)
		require.Error(t, err)
		assert.Nil(t, client)
		assert.Contains(t, err.Error(), "read TLS cert file")
	})

	t.Run("invalid PEM in TLSCert", func(t *testing.T) {
		dir := t.TempDir()
		invalidCert := filepath.Join(dir, "invalid-cert.pem")
		require.NoError(t, os.WriteFile(invalidCert, []byte("NOT-A-PEM-FILE"), 0o644))

		cfg := config.Config{
			TLSCert: invalidCert,
		}
		client, err := buildProxyClient(cfg)
		require.Error(t, err)
		assert.Nil(t, client)
		assert.Contains(t, err.Error(), "failed to append certs from TLS cert file")
	})
}

func TestBuildProxyClient_ClientCertificates(t *testing.T) {
	dir := t.TempDir()
	certPath, keyPath := generateTestCertAndKey(t, dir)

	t.Run("loads client cert via RaftCertFile and RaftKeyFile", func(t *testing.T) {
		cfg := config.Config{
			RaftCertFile: certPath,
			RaftKeyFile:  keyPath,
		}
		client, err := buildProxyClient(cfg)
		require.NoError(t, err)
		require.NotNil(t, client)
		require.NotNil(t, client.TLSConfig)
		assert.Len(t, client.TLSConfig.Certificates, 1)
	})

	t.Run("loads client cert via TLSCert and TLSKey", func(t *testing.T) {
		cfg := config.Config{
			TLSCert: certPath,
			TLSKey:  keyPath,
		}
		client, err := buildProxyClient(cfg)
		require.NoError(t, err)
		require.NotNil(t, client)
		require.NotNil(t, client.TLSConfig)
		assert.Len(t, client.TLSConfig.Certificates, 1)
	})
}

func TestBuildProxyClient_Timeouts(t *testing.T) {
	client, err := buildProxyClient(config.Config{})
	require.NoError(t, err)
	require.NotNil(t, client)
	assert.Equal(t, 30*time.Second, client.ReadTimeout)
	assert.Equal(t, 10*time.Second, client.WriteTimeout)
	assert.Equal(t, 60*time.Second, client.MaxConnDuration)
}

func TestBuildProxyClient_ServerName(t *testing.T) {
	t.Run("default empty server name", func(t *testing.T) {
		client, err := buildProxyClient(config.Config{})
		require.NoError(t, err)
		require.NotNil(t, client)
		require.NotNil(t, client.TLSConfig)
		assert.Empty(t, client.TLSConfig.ServerName)
	})

	t.Run("configured RaftTLSServerName", func(t *testing.T) {
		client, err := buildProxyClient(config.Config{
			RaftTLSServerName: "peer.grantory.internal",
		})
		require.NoError(t, err)
		require.NotNil(t, client)
		require.NotNil(t, client.TLSConfig)
		assert.Equal(t, "peer.grantory.internal", client.TLSConfig.ServerName)
	})
}

func TestServerNew_RaftEnabledFailFastProxyClient(t *testing.T) {
	cfg := config.Config{
		Database:     t.TempDir(),
		RaftBind:     "127.0.0.1:18099",
		RaftCAFile:   "/non/existent/ca.pem",
		RaftCertFile: "/non/existent/cert.pem",
		RaftKeyFile:  "/non/existent/key.pem",
	}
	srv, err := New(context.Background(), cfg)
	require.Error(t, err)
	assert.Nil(t, srv)
	assert.Contains(t, err.Error(), "proxy client")
}

func TestReadinessEndpoint_RaftLeaderCheck(t *testing.T) {
	t.Run("returns 503 when raft enabled but no leader elected", func(t *testing.T) {
		cfg := config.Config{
			Database: t.TempDir(),
			RaftBind: "127.0.0.1:0",
		}
		srv, err := New(context.Background(), cfg)
		require.NoError(t, err)
		defer func() { _ = srv.Close() }()

		app := fiber.New(fiber.Config{DisableStartupMessage: true})
		app.Get("/readyz", srv.handleReadiness)

		res := sendTestRequest(t, app, http.MethodGet, "/readyz", nil, nil)
		assert.Equal(t, http.StatusServiceUnavailable, res.StatusCode)
		assert.Equal(t, "1", res.Header.Get("Retry-After"))
	})

	t.Run("returns 200 when raft enabled and leader elected", func(t *testing.T) {
		cfg := config.Config{
			Database:            t.TempDir(),
			RaftBind:            "127.0.0.1:0",
			RaftBootstrapExpect: 1,
			RaftNodeID:          "node-1",
		}
		srv, err := New(context.Background(), cfg)
		require.NoError(t, err)
		defer func() { _ = srv.Close() }()

		require.Eventually(t, func() bool {
			return srv.RaftNode().IsLeader() || srv.RaftNode().LeaderAddr() != ""
		}, 5*time.Second, 50*time.Millisecond)

		app := fiber.New(fiber.Config{DisableStartupMessage: true})
		app.Get("/readyz", srv.handleReadiness)

		res := sendTestRequest(t, app, http.MethodGet, "/readyz", nil, nil)
		assert.Equal(t, http.StatusOK, res.StatusCode)
	})

	t.Run("returns 200 when raft disabled", func(t *testing.T) {
		cfg := config.Config{
			Database: t.TempDir(),
		}
		srv, err := New(context.Background(), cfg)
		require.NoError(t, err)
		defer func() { _ = srv.Close() }()

		app := fiber.New(fiber.Config{DisableStartupMessage: true})
		app.Get("/readyz", srv.handleReadiness)

		res := sendTestRequest(t, app, http.MethodGet, "/readyz", nil, nil)
		assert.Equal(t, http.StatusOK, res.StatusCode)
	})
}

func TestServerNewEmptyDatabaseWithRaftEnabled(t *testing.T) {
	t.Chdir(t.TempDir())

	cfg := config.Config{
		Database:            "",
		RaftBind:            "127.0.0.1:0",
		RaftBootstrapExpect: 1,
		RaftNodeID:          "node-empty-db",
	}
	srv, err := New(context.Background(), cfg)
	require.NoError(t, err)
	require.NotNil(t, srv)
	defer func() { _ = srv.Close() }()

	require.NotNil(t, srv.RaftNode())
}

func TestServerFollowerClusterJoinRoutesThroughClusterRoutingMiddleware(t *testing.T) {
	cfg := config.Config{
		Database:            t.TempDir(),
		RaftBind:            "127.0.0.1:0",
		RaftAdvertise:       "127.0.0.1:9090",
		RaftBootstrapExpect: 3,
		RaftNodeID:          "follower-node-1",
		RaftPeers:           []string{"follower-node-1=127.0.0.1:0", "peer-2=127.0.0.1:9091", "peer-3=127.0.0.1:9092"},
		RaftClusterSecret:   "test-cluster-secret",
	}

	srv, err := New(context.Background(), cfg)
	require.NoError(t, err)
	defer func() { _ = srv.Close() }()

	require.False(t, srv.RaftNode().IsLeader())

	app := srv.buildApp()

	joinPayload := map[string]any{
		"node_id": "new-node",
		"address": "127.0.0.1:9999",
	}
	removePayload := map[string]any{
		"node_id": "remove-node",
	}

	// 1. Unauthenticated POST /api/v1/cluster/join on follower returns 401 Unauthorized
	unauthJoinRes := sendTestRequest(t, app, http.MethodPost, "/api/v1/cluster/join", nil, joinPayload)
	assert.Equal(t, http.StatusUnauthorized, unauthJoinRes.StatusCode)

	// 2. Unauthenticated POST /api/v1/cluster/remove on follower returns 401 Unauthorized
	unauthRemoveRes := sendTestRequest(t, app, http.MethodPost, "/api/v1/cluster/remove", nil, removePayload)
	assert.Equal(t, http.StatusUnauthorized, unauthRemoveRes.StatusCode)

	// 3. Authenticated requests pass auth and route through clusterRoutingMiddleware.
	// With no leader elected, clusterRoutingMiddleware returns HTTP 503 Service Unavailable with Retry-After: 1.
	headers := map[string]string{
		"Authorization": "Bearer test-cluster-secret",
	}
	res := sendTestRequest(t, app, http.MethodPost, "/api/v1/cluster/join", headers, joinPayload)
	assert.Equal(t, http.StatusServiceUnavailable, res.StatusCode)
	assert.Equal(t, "1", res.Header.Get("Retry-After"))

	resRemove := sendTestRequest(t, app, http.MethodPost, "/api/v1/cluster/remove", headers, removePayload)
	assert.Equal(t, http.StatusServiceUnavailable, resRemove.StatusCode)
	assert.Equal(t, "1", resRemove.Header.Get("Retry-After"))
}

func TestServerFollowerClusterEndpointsUnconfiguredSecret(t *testing.T) {
	cfg := config.Config{
		Database:            t.TempDir(),
		RaftBind:            "127.0.0.1:0",
		RaftAdvertise:       "127.0.0.1:9090",
		RaftBootstrapExpect: 3,
		RaftNodeID:          "follower-node-1",
		RaftPeers:           []string{"follower-node-1=127.0.0.1:0", "peer-2=127.0.0.1:9091", "peer-3=127.0.0.1:9092"},
		RaftClusterSecret:   "",
	}

	srv, err := New(context.Background(), cfg)
	require.NoError(t, err)
	defer func() { _ = srv.Close() }()

	app := srv.buildApp()

	joinPayload := map[string]any{
		"node_id": "new-node",
		"address": "127.0.0.1:9999",
	}
	removePayload := map[string]any{
		"node_id": "remove-node",
	}

	resJoin := sendTestRequest(t, app, http.MethodPost, "/api/v1/cluster/join", nil, joinPayload)
	assert.Equal(t, http.StatusForbidden, resJoin.StatusCode)

	resRemove := sendTestRequest(t, app, http.MethodPost, "/api/v1/cluster/remove", nil, removePayload)
	assert.Equal(t, http.StatusForbidden, resRemove.StatusCode)
}

func TestServerWriteEndpoints_RaftFailoverReturns503WithRetryAfter(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	sqlStore, err := storage.New(ctx, dir+"/test.db")
	require.NoError(t, err)
	defer func() { _ = sqlStore.Close() }()
	require.NoError(t, sqlStore.Migrate(ctx))

	proposer := &mockProposer{}
	raftStore := newRaftStore(sqlStore, proposer, store.DefaultNamespace)

	createdHost, err := sqlStore.CreateHost(ctx, storage.Host{UniqueKey: "h-1-key"})
	require.NoError(t, err)
	createdReq, err := sqlStore.CreateRequest(ctx, storage.Request{HostID: createdHost.ID, Version: 1})
	require.NoError(t, err)

	app := fiber.New(fiber.Config{DisableStartupMessage: true})
	app.Use(requestLoggingMiddleware())
	api := app.Group("/", func(c *fiber.Ctx) error {
		c.Locals(storeCtxKey, raftStore)
		c.Locals(namespaceCtxKey, store.DefaultNamespace)
		return c.Next()
	})
	registerHostRoutes(api)
	registerRequestRoutes(api)
	registerRegisterRoutes(api)
	registerSchemaDefinitionRoutes(api)
	registerGrantRoutes(api)

	for _, tc := range []struct {
		err         error
		expectedMsg string
	}{
		{hashiraft.ErrNotLeader, "not cluster leader"},
		{hashiraft.ErrLeadershipLost, "cluster leader changed during operation"},
	} {
		t.Run("failover error "+tc.err.Error(), func(t *testing.T) {
			proposer.propErr = tc.err

			// 1. POST /hosts
			res := sendTestRequest(t, app, http.MethodPost, "/hosts", nil, map[string]any{
				"unique_key": "host-failover",
			})
			assert.Equal(t, http.StatusServiceUnavailable, res.StatusCode)
			assert.Equal(t, "1", res.Header.Get("Retry-After"))
			body, err := io.ReadAll(res.Body)
			require.NoError(t, err)
			assert.Contains(t, string(body), tc.expectedMsg)

			// 2. POST /requests
			res = sendTestRequest(t, app, http.MethodPost, "/requests", nil, map[string]any{
				"host_id": createdHost.ID,
				"payload": map[string]any{"action": "test"},
			})
			assert.Equal(t, http.StatusServiceUnavailable, res.StatusCode)
			assert.Equal(t, "1", res.Header.Get("Retry-After"))
			body, err = io.ReadAll(res.Body)
			require.NoError(t, err)
			assert.Contains(t, string(body), tc.expectedMsg)

			// 3. POST /registers
			res = sendTestRequest(t, app, http.MethodPost, "/registers", nil, map[string]any{
				"host_id":    createdHost.ID,
				"unique_key": "reg-failover",
			})
			assert.Equal(t, http.StatusServiceUnavailable, res.StatusCode)
			assert.Equal(t, "1", res.Header.Get("Retry-After"))
			body, err = io.ReadAll(res.Body)
			require.NoError(t, err)
			assert.Contains(t, string(body), tc.expectedMsg)

			// 4. POST /schema-definitions
			res = sendTestRequest(t, app, http.MethodPost, "/schema-definitions", nil, map[string]any{
				"unique_key": "schema-failover",
				"schema":     map[string]any{"type": "object"},
			})
			assert.Equal(t, http.StatusServiceUnavailable, res.StatusCode)
			assert.Equal(t, "1", res.Header.Get("Retry-After"))
			body, err = io.ReadAll(res.Body)
			require.NoError(t, err)
			assert.Contains(t, string(body), tc.expectedMsg)

			// 5. POST /grants
			res = sendTestRequest(t, app, http.MethodPost, "/grants", nil, map[string]any{
				"request_id":      createdReq.ID,
				"request_version": 1,
				"payload":         map[string]any{"status": "ok"},
			})
			assert.Equal(t, http.StatusServiceUnavailable, res.StatusCode)
			assert.Equal(t, "1", res.Header.Get("Retry-After"))
			body, err = io.ReadAll(res.Body)
			require.NoError(t, err)
			assert.Contains(t, string(body), tc.expectedMsg)

			// 6. DELETE /hosts/:id
			res = sendTestRequest(t, app, http.MethodDelete, "/hosts/"+createdHost.ID, nil, nil)
			assert.Equal(t, http.StatusServiceUnavailable, res.StatusCode)
			assert.Equal(t, "1", res.Header.Get("Retry-After"))
			body, err = io.ReadAll(res.Body)
			require.NoError(t, err)
			assert.Contains(t, string(body), tc.expectedMsg)
		})
	}
}

func TestAdminDeleteHost(t *testing.T) {
	pubKeyHex := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

	t.Run("unconfigured RaftClusterSecret returns 403 Forbidden", func(t *testing.T) {
		srv, err := New(context.Background(), config.Config{
			Database:          t.TempDir(),
			RaftClusterSecret: "",
		})
		require.NoError(t, err)
		defer func() { _ = srv.Close() }()

		app := srv.buildApp()

		res := sendTestRequest(t, app, http.MethodPost, "/hosts", nil, map[string]any{
			"unique_key": "host-unconfigured",
			"public_key": pubKeyHex,
		})
		require.Equal(t, http.StatusCreated, res.StatusCode)
		var host struct {
			ID string `json:"id"`
		}
		require.NoError(t, json.NewDecoder(res.Body).Decode(&host))

		delRes := sendTestRequest(t, app, http.MethodDelete, "/api/v1/admin/hosts/"+host.ID, map[string]string{
			"Authorization": "Bearer any-secret",
		}, nil)
		assert.Equal(t, http.StatusForbidden, delRes.StatusCode)

		getRes := sendTestRequest(t, app, http.MethodGet, "/hosts/"+host.ID, nil, nil)
		assert.Equal(t, http.StatusOK, getRes.StatusCode)
	})

	t.Run("strictly requires Authorization Bearer secret and deletes key-bearing host", func(t *testing.T) {
		srv, err := New(context.Background(), config.Config{
			Database:          t.TempDir(),
			RaftClusterSecret: "admin-secret-123",
		})
		require.NoError(t, err)
		defer func() { _ = srv.Close() }()

		app := srv.buildApp()

		res := sendTestRequest(t, app, http.MethodPost, "/hosts", nil, map[string]any{
			"unique_key": "host-lost-key",
			"public_key": pubKeyHex,
		})
		require.Equal(t, http.StatusCreated, res.StatusCode)
		var host struct {
			ID string `json:"id"`
		}
		require.NoError(t, json.NewDecoder(res.Body).Decode(&host))

		// Existing DELETE /hosts/:id still requires host signature
		regularDel := sendTestRequest(t, app, http.MethodDelete, "/hosts/"+host.ID, map[string]string{
			"Authorization": "Bearer admin-secret-123",
		}, nil)
		assert.Equal(t, http.StatusUnauthorized, regularDel.StatusCode)

		// Missing Authorization header -> 401
		resNoAuth := sendTestRequest(t, app, http.MethodDelete, "/api/v1/admin/hosts/"+host.ID, nil, nil)
		assert.Equal(t, http.StatusUnauthorized, resNoAuth.StatusCode)

		// Wrong Bearer token -> 401
		resWrong := sendTestRequest(t, app, http.MethodDelete, "/api/v1/admin/hosts/"+host.ID, map[string]string{
			"Authorization": "Bearer wrong-secret",
		}, nil)
		assert.Equal(t, http.StatusUnauthorized, resWrong.StatusCode)

		// Raw secret without Bearer prefix -> 401
		resNoBearer := sendTestRequest(t, app, http.MethodDelete, "/api/v1/admin/hosts/"+host.ID, map[string]string{
			"Authorization": "admin-secret-123",
		}, nil)
		assert.Equal(t, http.StatusUnauthorized, resNoBearer.StatusCode)

		// Empty Bearer token -> 401
		resEmptyBearer := sendTestRequest(t, app, http.MethodDelete, "/api/v1/admin/hosts/"+host.ID, map[string]string{
			"Authorization": "Bearer ",
		}, nil)
		assert.Equal(t, http.StatusUnauthorized, resEmptyBearer.StatusCode)

		// Valid Bearer secret -> 204 No Content and host is deleted
		resValid := sendTestRequest(t, app, http.MethodDelete, "/api/v1/admin/hosts/"+host.ID, map[string]string{
			"Authorization": "Bearer admin-secret-123",
		}, nil)
		assert.Equal(t, http.StatusNoContent, resValid.StatusCode)

		// Host is gone
		getRes := sendTestRequest(t, app, http.MethodGet, "/hosts/"+host.ID, nil, nil)
		assert.Equal(t, http.StatusNotFound, getRes.StatusCode)

		// Deleting again returns 404 Not Found
		resMissing := sendTestRequest(t, app, http.MethodDelete, "/api/v1/admin/hosts/"+host.ID, map[string]string{
			"Authorization": "Bearer admin-secret-123",
		}, nil)
		assert.Equal(t, http.StatusNotFound, resMissing.StatusCode)
	})

	t.Run("accepts case-insensitive bearer scheme, tab separator, and REMOTE_USER namespace", func(t *testing.T) {
		srv, err := New(context.Background(), config.Config{
			Database:          t.TempDir(),
			RaftClusterSecret: "admin-secret-123",
		})
		require.NoError(t, err)
		defer func() { _ = srv.Close() }()

		app := srv.buildApp()

		// Create host in non-default namespace "tenant-alpha"
		nsHeaders := map[string]string{"REMOTE_USER": "tenant-alpha"}
		res1 := sendTestRequest(t, app, http.MethodPost, "/hosts", nsHeaders, map[string]any{
			"unique_key": "host-ns-1",
			"public_key": pubKeyHex,
		})
		require.Equal(t, http.StatusCreated, res1.StatusCode)
		var host1 struct {
			ID string `json:"id"`
		}
		require.NoError(t, json.NewDecoder(res1.Body).Decode(&host1))

		res2 := sendTestRequest(t, app, http.MethodPost, "/hosts", nsHeaders, map[string]any{
			"unique_key": "host-ns-2",
			"public_key": pubKeyHex,
		})
		require.Equal(t, http.StatusCreated, res2.StatusCode)
		var host2 struct {
			ID string `json:"id"`
		}
		require.NoError(t, json.NewDecoder(res2.Body).Decode(&host2))

		// Default namespace does not see tenant-alpha host -> 404
		wrongNS := sendTestRequest(t, app, http.MethodDelete, "/api/v1/admin/hosts/"+host1.ID, map[string]string{
			"Authorization": "Bearer admin-secret-123",
		}, nil)
		assert.Equal(t, http.StatusNotFound, wrongNS.StatusCode)

		// Case-insensitive "bearer " scheme deletes host1 in tenant-alpha
		del1 := sendTestRequest(t, app, http.MethodDelete, "/api/v1/admin/hosts/"+host1.ID, map[string]string{
			"Authorization": "bearer admin-secret-123",
			"REMOTE_USER":   "tenant-alpha",
		}, nil)
		assert.Equal(t, http.StatusNoContent, del1.StatusCode)

		// Tab-delimited "Bearer\t" deletes host2 in tenant-alpha
		del2 := sendTestRequest(t, app, http.MethodDelete, "/api/v1/admin/hosts/"+host2.ID, map[string]string{
			"Authorization": "Bearer\tadmin-secret-123",
			"REMOTE_USER":   "tenant-alpha",
		}, nil)
		assert.Equal(t, http.StatusNoContent, del2.StatusCode)

		// Both hosts are gone from tenant-alpha
		get1 := sendTestRequest(t, app, http.MethodGet, "/hosts/"+host1.ID, nsHeaders, nil)
		assert.Equal(t, http.StatusNotFound, get1.StatusCode)
		get2 := sendTestRequest(t, app, http.MethodGet, "/hosts/"+host2.ID, nsHeaders, nil)
		assert.Equal(t, http.StatusNotFound, get2.StatusCode)
	})

	t.Run("follower routes authenticated admin host delete through clusterRoutingMiddleware", func(t *testing.T) {
		srv, err := New(context.Background(), config.Config{
			Database:            t.TempDir(),
			RaftBind:            "127.0.0.1:0",
			RaftAdvertise:       "127.0.0.1:9090",
			RaftBootstrapExpect: 3,
			RaftNodeID:          "follower-node-1",
			RaftPeers:           []string{"follower-node-1=127.0.0.1:0", "peer-2=127.0.0.1:9091", "peer-3=127.0.0.1:9092"},
			RaftClusterSecret:   "test-cluster-secret",
		})
		require.NoError(t, err)
		defer func() { _ = srv.Close() }()

		require.False(t, srv.RaftNode().IsLeader())
		app := srv.buildApp()

		// Unauthenticated request blocked before proxying
		unauthRes := sendTestRequest(t, app, http.MethodDelete, "/api/v1/admin/hosts/some-host-id", nil, nil)
		assert.Equal(t, http.StatusUnauthorized, unauthRes.StatusCode)

		// Authenticated request routes through clusterRoutingMiddleware (503 when no leader elected)
		authRes := sendTestRequest(t, app, http.MethodDelete, "/api/v1/admin/hosts/some-host-id", map[string]string{
			"Authorization": "Bearer test-cluster-secret",
		}, nil)
		assert.Equal(t, http.StatusServiceUnavailable, authRes.StatusCode)
		assert.Equal(t, "1", authRes.Header.Get("Retry-After"))
	})
}

func TestAdminUpdateHost(t *testing.T) {
	_, oldPriv, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	oldPubHex := hex.EncodeToString(oldPriv.Public().(ed25519.PublicKey))

	_, newPriv, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	newPubHex := hex.EncodeToString(newPriv.Public().(ed25519.PublicKey))

	t.Run("unconfigured RaftClusterSecret returns 403 Forbidden", func(t *testing.T) {
		srv, err := New(context.Background(), config.Config{
			Database:          t.TempDir(),
			RaftClusterSecret: "",
		})
		require.NoError(t, err)
		defer func() { _ = srv.Close() }()

		app := srv.buildApp()

		res := sendTestRequest(t, app, http.MethodPost, "/hosts", nil, map[string]any{
			"unique_key": "host-unconfigured-put",
			"public_key": oldPubHex,
		})
		require.Equal(t, http.StatusCreated, res.StatusCode)
		var host struct {
			ID string `json:"id"`
		}
		require.NoError(t, json.NewDecoder(res.Body).Decode(&host))

		putRes := sendTestRequest(t, app, http.MethodPut, "/api/v1/admin/hosts/"+host.ID, map[string]string{
			"Authorization": "Bearer any-secret",
		}, map[string]any{
			"public_key": newPubHex,
		})
		assert.Equal(t, http.StatusForbidden, putRes.StatusCode)
	})

	t.Run("updates public_key in place, preserves requests/grants, and enforces auth & validation", func(t *testing.T) {
		srv, err := New(context.Background(), config.Config{
			Database:          t.TempDir(),
			RaftClusterSecret: "admin-secret-123",
		})
		require.NoError(t, err)
		defer func() { _ = srv.Close() }()

		app := srv.buildApp()

		// Create host with old public key
		res := sendTestRequest(t, app, http.MethodPost, "/hosts", nil, map[string]any{
			"unique_key": "host-rotate-key",
			"public_key": oldPubHex,
		})
		require.Equal(t, http.StatusCreated, res.StatusCode)
		var host struct {
			ID string `json:"id"`
		}
		require.NoError(t, json.NewDecoder(res.Body).Decode(&host))

		// Create a request owned by this host (signed with oldPriv)
		reqBody, err := json.Marshal(map[string]any{
			"host_id":    host.ID,
			"unique_key": "req-preserved",
			"payload":    map[string]any{"bucket": "important-data"},
		})
		require.NoError(t, err)
		ts1 := fmt.Sprintf("%d", time.Now().Unix()+100)
		nonce1 := "nonce-1"
		createReqRes := sendTestRequestRaw(t, app, http.MethodPost, "/requests", map[string]string{
			"Content-Type":         "application/json",
			"X-Grantory-Timestamp": ts1,
			"X-Grantory-Nonce":     nonce1,
			"X-Grantory-Signature": sign(oldPriv, ts1, nonce1, http.MethodPost, "/requests", string(reqBody)),
		}, reqBody)
		require.Equal(t, http.StatusCreated, createReqRes.StatusCode)
		var createdReq struct {
			ID string `json:"id"`
		}
		require.NoError(t, json.NewDecoder(createReqRes.Body).Decode(&createdReq))

		// Auth checks -> 401
		assert.Equal(t, http.StatusUnauthorized, sendTestRequest(t, app, http.MethodPut, "/api/v1/admin/hosts/"+host.ID, nil, map[string]any{"public_key": newPubHex}).StatusCode)
		assert.Equal(t, http.StatusUnauthorized, sendTestRequest(t, app, http.MethodPut, "/api/v1/admin/hosts/"+host.ID, map[string]string{"Authorization": "Bearer wrong"}, map[string]any{"public_key": newPubHex}).StatusCode)

		// Validation checks -> 400
		assert.Equal(t, http.StatusBadRequest, sendTestRequest(t, app, http.MethodPut, "/api/v1/admin/hosts/"+host.ID, map[string]string{"Authorization": "Bearer admin-secret-123"}, map[string]any{}).StatusCode)
		assert.Equal(t, http.StatusBadRequest, sendTestRequest(t, app, http.MethodPut, "/api/v1/admin/hosts/"+host.ID, map[string]string{"Authorization": "Bearer admin-secret-123"}, map[string]any{"public_key": "not-hex"}).StatusCode)
		assert.Equal(t, http.StatusBadRequest, sendTestRequest(t, app, http.MethodPut, "/api/v1/admin/hosts/"+host.ID, map[string]string{"Authorization": "Bearer admin-secret-123"}, map[string]any{"public_key": "abcd"}).StatusCode)

		// Valid Bearer secret + valid new public_key (with whitespace/uppercase) -> 200 OK
		putRes := sendTestRequest(t, app, http.MethodPut, "/api/v1/admin/hosts/"+host.ID, map[string]string{
			"Authorization": "Bearer admin-secret-123",
		}, map[string]any{
			"public_key": "  " + strings.ToUpper(newPubHex) + "\n",
		})
		assert.Equal(t, http.StatusOK, putRes.StatusCode)
		var updated struct {
			ID        string `json:"id"`
			UniqueKey string `json:"unique_key"`
			PublicKey string `json:"public_key"`
		}
		require.NoError(t, json.NewDecoder(putRes.Body).Decode(&updated))
		assert.Equal(t, host.ID, updated.ID)
		assert.Equal(t, "host-rotate-key", updated.UniqueKey)
		assert.Equal(t, newPubHex, updated.PublicKey)

		// Existing request is preserved
		getReqRes := sendTestRequest(t, app, http.MethodGet, "/requests/"+createdReq.ID, nil, nil)
		assert.Equal(t, http.StatusOK, getReqRes.StatusCode)

		// Old private key is rejected, new private key is accepted
		labelBody := []byte(`{"labels":{"rotated":"true"}}`)
		tsOld := fmt.Sprintf("%d", time.Now().Unix()+1)
		nonceOld := "nonce-old"
		oldSigRes := sendTestRequestRaw(t, app, http.MethodPatch, "/hosts/"+host.ID+"/labels", map[string]string{
			"Content-Type":         "application/json",
			"X-Grantory-Timestamp": tsOld,
			"X-Grantory-Nonce":     nonceOld,
			"X-Grantory-Signature": sign(oldPriv, tsOld, nonceOld, http.MethodPatch, "/hosts/"+host.ID+"/labels", string(labelBody)),
		}, labelBody)
		assert.Equal(t, http.StatusUnauthorized, oldSigRes.StatusCode)
		tsNew := fmt.Sprintf("%d", time.Now().Unix())
		nonceNew := "nonce-new"
		newSigRes := sendTestRequestRaw(t, app, http.MethodPatch, "/hosts/"+host.ID+"/labels", map[string]string{
			"Content-Type":         "application/json",
			"X-Grantory-Timestamp": tsNew,
			"X-Grantory-Nonce":     nonceNew,
			"X-Grantory-Signature": sign(newPriv, tsNew, nonceNew, http.MethodPatch, "/hosts/"+host.ID+"/labels", string(labelBody)),
		}, labelBody)
		assert.Equal(t, http.StatusOK, newSigRes.StatusCode)

		// Non-existent host -> 404
		missingRes := sendTestRequest(t, app, http.MethodPut, "/api/v1/admin/hosts/nonexistent-id", map[string]string{
			"Authorization": "Bearer admin-secret-123",
		}, map[string]any{
			"public_key": newPubHex,
		})
		assert.Equal(t, http.StatusNotFound, missingRes.StatusCode)
	})

	t.Run("respects REMOTE_USER namespace isolation", func(t *testing.T) {
		srv, err := New(context.Background(), config.Config{
			Database:          t.TempDir(),
			RaftClusterSecret: "admin-secret-123",
		})
		require.NoError(t, err)
		defer func() { _ = srv.Close() }()

		app := srv.buildApp()

		res := sendTestRequest(t, app, http.MethodPost, "/hosts", map[string]string{"REMOTE_USER": "tenant-alpha"}, map[string]any{
			"unique_key": "host-ns-put",
			"public_key": oldPubHex,
		})
		require.Equal(t, http.StatusCreated, res.StatusCode)
		var host struct {
			ID string `json:"id"`
		}
		require.NoError(t, json.NewDecoder(res.Body).Decode(&host))

		// Wrong namespace -> 404
		wrongNS := sendTestRequest(t, app, http.MethodPut, "/api/v1/admin/hosts/"+host.ID, map[string]string{
			"Authorization": "Bearer admin-secret-123",
		}, map[string]any{
			"public_key": newPubHex,
		})
		assert.Equal(t, http.StatusNotFound, wrongNS.StatusCode)

		// Correct namespace -> 200
		rightNS := sendTestRequest(t, app, http.MethodPut, "/api/v1/admin/hosts/"+host.ID, map[string]string{
			"Authorization": "Bearer admin-secret-123",
			"REMOTE_USER":   "tenant-alpha",
		}, map[string]any{
			"public_key": newPubHex,
		})
		assert.Equal(t, http.StatusOK, rightNS.StatusCode)
	})
}
