package main_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"os"
	"testing"
)

// Rampart docs/54 W7: the reader carries who made a package and where it is described, as the document states it. A
// field the document leaves out, or fills with NOASSERTION or NONE, is left out of the line: the host stores nothing
// rather than a guess. JSON and tag-value.
func TestSPDX_Wasm_ComponentIdentity(t *testing.T) {
	ctx := context.Background()
	wasmCode, err := os.ReadFile(compileWasm(t))
	if err != nil {
		t.Fatal(err)
	}
	byRef := func(t *testing.T, doc string) map[string]map[string]any {
		t.Helper()
		stdout, stderr, err := runWasm(ctx, t, wasmCode, []byte(doc), nil)
		if err != nil {
			t.Fatalf("%v\n%s", err, stderr)
		}
		out := map[string]map[string]any{}
		sc := bufio.NewScanner(bytes.NewReader(stdout))
		for sc.Scan() {
			var ev map[string]any
			if err := json.Unmarshal(sc.Bytes(), &ev); err != nil {
				t.Fatal(err)
			}
			if ev["type"] == "component" {
				out[ev["ref"].(string)] = ev
			}
		}
		return out
	}
	want := map[string]any{
		"cpe":            "cpe:2.3:a:acme:lib:1.0:*:*:*:*:*:*:*",
		"supplier":       "Acme Corp",
		"authors":        []any{"Jane Doe (jane@acme.example)"},
		"copyright":      "Copyright 2026 Acme",
		"component_type": "library",
		"external_refs": []any{
			map[string]any{"type": "website", "url": "https://acme.example"},
			map[string]any{"type": "distribution", "url": "https://dl.acme.example/lib-1.0.tgz"},
			map[string]any{"type": "advisory", "url": "https://acme.example/advisories"},
		},
	}
	identityKeys := []string{"cpe", "supplier", "authors", "publisher", "copyright", "component_type", "external_refs"}
	check := func(t *testing.T, label string, got map[string]any) {
		t.Helper()
		for k, w := range want {
			g, _ := json.Marshal(got[k])
			wj, _ := json.Marshal(w)
			if string(g) != string(wj) {
				t.Errorf("%s: %s = %s, want %s", label, k, g, wj)
			}
		}
		if _, ok := got["publisher"]; ok {
			t.Errorf("%s: SPDX has no publisher, got %v", label, got["publisher"])
		}
	}
	absent := func(t *testing.T, label string, got map[string]any) {
		t.Helper()
		if got == nil {
			t.Fatalf("%s: component missing", label)
		}
		for _, k := range identityKeys {
			if _, ok := got[k]; ok {
				t.Errorf("%s: %s is %v, want it left out", label, k, got[k])
			}
		}
	}

	jsonDoc := `{"spdxVersion":"SPDX-2.3","SPDXID":"SPDXRef-DOCUMENT","name":"doc","packages":[
	 {"SPDXID":"SPDXRef-full","name":"lib","versionInfo":"1.0","supplier":"Organization: Acme Corp",
	  "originator":"Person: Jane Doe (jane@acme.example)","copyrightText":"Copyright 2026 Acme","primaryPackagePurpose":"LIBRARY",
	  "homepage":"https://acme.example","downloadLocation":"https://dl.acme.example/lib-1.0.tgz",
	  "externalRefs":[
	   {"referenceCategory":"PACKAGE-MANAGER","referenceType":"purl","referenceLocator":"pkg:npm/lib@1.0"},
	   {"referenceCategory":"SECURITY","referenceType":"cpe23Type","referenceLocator":"cpe:2.3:a:acme:lib:1.0:*:*:*:*:*:*:*"},
	   {"referenceCategory":"SECURITY","referenceType":"cpe22Type","referenceLocator":"cpe:/a:acme:lib:1.0"},
	   {"referenceCategory":"SECURITY","referenceType":"advisory","referenceLocator":"https://acme.example/advisories"},
	   {"referenceCategory":"OTHER","referenceType":"swh","referenceLocator":"swh:1:cnt:94a9ed024d3859793618152ea559a168bbcbb5e2"}]},
	 {"SPDXID":"SPDXRef-bare","name":"bare","versionInfo":"1","supplier":"NOASSERTION","originator":"NOASSERTION",
	  "copyrightText":"NONE","primaryPackagePurpose":"SOURCE","homepage":"NOASSERTION","downloadLocation":"NOASSERTION"}]}`
	got := byRef(t, jsonDoc)
	check(t, "JSON", got["SPDXRef-full"])
	absent(t, "JSON bare", got["SPDXRef-bare"])

	tagDoc := `SPDXVersion: SPDX-2.3
DataLicense: CC0-1.0
SPDXID: SPDXRef-DOCUMENT
DocumentName: doc

PackageName: lib
SPDXID: SPDXRef-full
PackageVersion: 1.0
PackageSupplier: Organization: Acme Corp
PackageOriginator: Person: Jane Doe (jane@acme.example)
PackageDownloadLocation: https://dl.acme.example/lib-1.0.tgz
PackageHomePage: https://acme.example
PrimaryPackagePurpose: LIBRARY
PackageCopyrightText: <text>Copyright 2026 Acme</text>
ExternalRef: PACKAGE-MANAGER purl pkg:npm/lib@1.0
ExternalRef: SECURITY cpe23Type cpe:2.3:a:acme:lib:1.0:*:*:*:*:*:*:*
ExternalRef: SECURITY advisory https://acme.example/advisories

PackageName: bare
SPDXID: SPDXRef-bare
PackageVersion: 1
PackageSupplier: NOASSERTION
PackageDownloadLocation: NONE
PackageCopyrightText: <text>first line
PackageName: not-a-package
</text>
`
	got = byRef(t, tagDoc)
	check(t, "tag-value", got["SPDXRef-full"])
	if got["SPDXRef-full"]["purl"] != "pkg:npm/lib@1.0" {
		t.Errorf("tag-value: purl = %v", got["SPDXRef-full"]["purl"])
	}
	// A multi-line text value is one value: a line inside it that looks like a tag starts no package.
	if len(got) != 2 {
		t.Errorf("tag-value: %d components, want 2: %v", len(got), got)
	}
	if got["SPDXRef-bare"]["copyright"] != "first line\nPackageName: not-a-package" {
		t.Errorf("tag-value bare: copyright = %q", got["SPDXRef-bare"]["copyright"])
	}
	for _, k := range []string{"cpe", "supplier", "authors", "component_type", "external_refs"} {
		if _, ok := got["SPDXRef-bare"][k]; ok {
			t.Errorf("tag-value bare: %s is %v, want it left out", k, got["SPDXRef-bare"][k])
		}
	}
}
