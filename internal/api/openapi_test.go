package api_test

import (
	"path/filepath"
	"strings"
	"testing"

	"os"

	"github.com/pb33f/libopenapi"
	validator "github.com/pb33f/libopenapi-validator"
	"github.com/pb33f/libopenapi/datamodel"
)

func validateOpenAPIBytes(raw []byte) error {
	docCfg := datamodel.NewDocumentConfiguration()
	docCfg.AllowFileReferences = false
	docCfg.AllowRemoteReferences = false

	doc, err := libopenapi.NewDocumentWithConfiguration(raw, docCfg)
	if err != nil {
		return err
	}
	defer doc.Release()

	if ver := doc.GetVersion(); !strings.HasPrefix(ver, "3.1") {
		return &specValidationError{msg: "unexpected OpenAPI version: " + ver}
	}

	v3Model, err := doc.BuildV3Model()
	if err != nil {
		return err
	}
	if v3Model != nil && v3Model.Index != nil {
		if errs := v3Model.Index.GetReferenceIndexErrors(); len(errs) > 0 {
			return errs[0]
		}
		if res := v3Model.Index.GetResolver(); res != nil {
			if errs := res.GetResolvingErrors(); len(errs) > 0 {
				return errs[0]
			}
		}
	}

	val, initErrs := validator.NewValidator(doc)
	if len(initErrs) > 0 {
		return initErrs[0]
	}
	defer val.Release()

	ok, valErrs := val.ValidateDocument()
	if !ok || len(valErrs) > 0 {
		if len(valErrs) > 0 {
			return valErrs[0]
		}
		return &specValidationError{msg: "OpenAPI document failed schema validation"}
	}
	return nil
}

type specValidationError struct {
	msg string
}

func (e *specValidationError) Error() string { return e.msg }

func TestOpenAPISpecValidationOffline(t *testing.T) {
	t.Run("repo openapi.yaml is valid OpenAPI 3.1", func(t *testing.T) {
		raw, err := os.ReadFile(filepath.Join("..", "..", "api", "openapi.yaml"))
		if err != nil {
			t.Fatalf("read api/openapi.yaml: %v", err)
		}
		if err := validateOpenAPIBytes(raw); err != nil {
			t.Fatalf("offline OpenAPI validation failed: %v", err)
		}
	})

	t.Run("broken schema and dangling ref rejected offline", func(t *testing.T) {
		badSpec := []byte(`
openapi: 3.1.0
info:
  title: Broken
  version: 0.0.1
paths:
  /broken:
    get:
      responses:
        "200":
          description: ok
          content:
            application/json:
              schema:
                $ref: "#/components/schemas/DoesNotExist"
`)
		if err := validateOpenAPIBytes(badSpec); err == nil {
			t.Fatal("expected error for OpenAPI spec with unresolved $ref, got nil")
		}
	})
}
