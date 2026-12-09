// Package cli tests migrate-config upgrades from 0.5 configurations to the 0.6 schema.
//
// Each test feeds a real legacy shape: minimumSeverity becomes failOn, and retired rules and preview allowlists are removed.
// A missing schemaVersion is added, untouched settings pass through, and an existing output file is refused.
// An explicit selection containing only rules retired in 0.7.0 must still select no active rules after migration.
package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/blundergoat/gruff-go/internal/config"
	"github.com/blundergoat/gruff-go/internal/rule"
)

const legacyV05ConfigFixture = `paths:
  ignore:
    - '.goat-flow/**'

minimumSeverity:
  summary: advisory

allowlists:
  acceptedAbbreviations:
    - HTTP
  secretPreviews: []

sensitiveData:
  previewAllowlist:
    - example

rules:
  complexity.cognitive:
    enabled: true
    severity: warning
    threshold: 25
  design.hotspot-file:
    enabled: true
    severity: warning
  security.sql-string-query:
    enabled: true
    severity: warning
  sensitive-data.high-entropy-string:
    enabled: true
    severity: warning
`

// TestMigrateConfigRewritesLegacyKeysAndRetiredRules checks dry-run and write paths on a 0.5-style config.
// Returns no value.
func TestMigrateConfigRewritesLegacyKeysAndRetiredRules(t *testing.T) {
	root := t.TempDir()
	srcPath := filepath.Join(root, "legacy.yaml")
	outPath := filepath.Join(root, "migrated.yaml")
	if err := os.WriteFile(srcPath, []byte(legacyV05ConfigFixture), 0o600); err != nil {
		t.Fatal(err)
	}

	var dryOut, dryErr bytes.Buffer
	if code := Main([]string{"migrate-config", "--config", srcPath, "--dry-run"}, &dryOut, &dryErr); code != 0 {
		t.Fatalf("dry-run exit = %d, stderr = %s", code, dryErr.String())
	}
	for _, want := range []string{
		"minimumSeverity map renamed to failOn",
		"removed secretPreviews",
		"removed previewAllowlist",
		"removed design.hotspot-file",
		"removed security.sql-string-query",
		"removed sensitive-data.high-entropy-string",
		"schemaVersion added as " + config.SchemaVersion,
		"Dry run: nothing written.",
	} {
		if !strings.Contains(dryOut.String(), want) {
			t.Fatalf("dry-run output missing %q; got:\n%s", want, dryOut.String())
		}
	}

	var writeOut, writeErr bytes.Buffer
	if code := Main([]string{"migrate-config", "--config", srcPath, "--output", outPath}, &writeOut, &writeErr); code != 0 {
		t.Fatalf("write exit = %d, stderr = %s", code, writeErr.String())
	}
	migratedBytes, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("read migrated output: %v", err)
	}
	defaults := rule.Defaults()
	parsed, err := config.Parse(migratedBytes, defaults.Definitions())
	if err != nil {
		t.Fatalf("migrated config failed validation: %v\n%s", err, string(migratedBytes))
	}
	if parsed.FailOn["summary"] != "advisory" {
		t.Fatalf("FailOn[summary] = %q, want advisory", parsed.FailOn["summary"])
	}
	if len(parsed.Allowlists.AcceptedAbbreviations) != 1 || parsed.Allowlists.AcceptedAbbreviations[0] != "HTTP" {
		t.Fatalf("AcceptedAbbreviations = %#v, want [HTTP]", parsed.Allowlists.AcceptedAbbreviations)
	}

	// Running again to the same destination must fail rather than overwrite.
	var secondOut, secondErr bytes.Buffer
	if code := Main([]string{"migrate-config", "--config", srcPath, "--output", outPath}, &secondOut, &secondErr); code != 2 {
		t.Fatalf("existing-output exit = %d, want 2; stdout=%s stderr=%s", code, secondOut.String(), secondErr.String())
	}
}

// TestMigrateConfigReportsCurrentConfigWithoutChanges confirms an already-valid 0.6 config passes through unchanged.
// Returns no value.
func TestMigrateConfigReportsCurrentConfigWithoutChanges(t *testing.T) {
	root := t.TempDir()
	current := "schemaVersion: \"" + config.SchemaVersion + "\"\n\nfailOn:\n  summary: advisory\n"
	srcPath := filepath.Join(root, "current.yaml")
	if err := os.WriteFile(srcPath, []byte(current), 0o600); err != nil {
		t.Fatal(err)
	}

	var out, errBuf bytes.Buffer
	if code := Main([]string{"migrate-config", "--config", srcPath, "--dry-run"}, &out, &errBuf); code != 0 {
		t.Fatalf("current dry-run exit = %d, stderr = %s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "is already current; no changes.") {
		t.Fatalf("expected already-current message; got:\n%s", out.String())
	}
}

// TestMigrateConfigPreservesRetiredOnlySelection checks that migration preserves a selection of one rule retired in 0.7.0.
// Both the inline rules list and the select block list must survive, or the migrated config would turn the default rules on.
// Returns no value.
func TestMigrateConfigPreservesRetiredOnlySelection(t *testing.T) {
	for name, selection := range map[string]string{
		"defer":         "selection:\n  rules: [maintainability.defer-in-loop]\n",
		"local replace": "select:\n  - dependency-go-mod-local-replace\n",
		"random":        "selection:\n  rules: [security.insecure-random-secret]\n",
	} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			srcPath := filepath.Join(root, "old.yaml")
			outPath := filepath.Join(root, "migrated.yaml")
			legacy := "minimumSeverity:\n  analyse: advisory\n" + selection
			if err := os.WriteFile(srcPath, []byte(legacy), 0o600); err != nil {
				t.Fatal(err)
			}
			var stdout, stderr bytes.Buffer
			if code := Main([]string{"migrate-config", "--config", srcPath, "--output", outPath}, &stdout, &stderr); code != 0 {
				t.Fatalf("migrate-config exit = %d; stderr = %s", code, &stderr)
			}
			migrated, err := os.ReadFile(outPath)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(string(migrated), selection) {
				t.Fatalf("migration dropped the explicit selection and would enable the defaults:\n%s", migrated)
			}
		})
	}
}

// TestMigrateConfigKeepsOneIDOfAnAllRetiredSelection checks a selection that names only rules retired in 0.7.0, in both spellings.
// Migration keeps the first retired ID in canonical form and removes the rest; an emptied list would turn the default rules on.
// Returns no value.
func TestMigrateConfigKeepsOneIDOfAnAllRetiredSelection(t *testing.T) {
	root := t.TempDir()
	srcPath := filepath.Join(root, "old.yaml")
	outPath := filepath.Join(root, "migrated.yaml")
	legacy := "minimumSeverity:\n  analyse: advisory\nselection:\n  rules: [maintainability-defer-in-loop, security.insecure-random-secret]\n"
	if err := os.WriteFile(srcPath, []byte(legacy), 0o600); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	if code := Main([]string{"migrate-config", "--config", srcPath, "--output", outPath}, &stdout, &stderr); code != 0 {
		t.Fatalf("migrate-config exit = %d; stderr = %s", code, &stderr)
	}
	migrated, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(migrated), "  rules: [maintainability.defer-in-loop]\n") || strings.Contains(string(migrated), "insecure-random-secret") {
		t.Fatalf("migration should keep only the first retired ID so the selection stays explicit:\n%s", migrated)
	}
}
