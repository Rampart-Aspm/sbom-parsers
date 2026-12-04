package main_test

import "testing"

// Rampart docs/54 W7: the first CPE Syft lists is carried as written, in either schema form (a string, or an object with
// cpe and source). A package with none has no cpe key. Syft's package type is an ecosystem, not a CycloneDX component
// type, so no component_type is emitted.
func TestSyft_Wasm_ComponentIdentity(t *testing.T) {
	code := compileWasm(t)
	doc := `{"artifacts":[
	  {"id":"1","name":"express","version":"4.18.2","type":"npm","purl":"pkg:npm/express@4.18.2",
	   "cpes":[{"cpe":"cpe:2.3:a:expressjs:express:4.18.2:*:*:*:*:node.js:*:*","source":"nvd-cpe-dictionary"},{"cpe":"cpe:2.3:a:express:express:4.18.2:*:*:*:*:*:*:*","source":"syft-generated"}]},
	  {"id":"2","name":"debug","version":"4.3.4","type":"npm","purl":"pkg:npm/debug@4.3.4","cpes":["cpe:2.3:a:debug:debug:4.3.4:*:*:*:*:*:*:*"]},
	  {"id":"3","name":"bare","version":"1","type":"npm","purl":"pkg:npm/bare@1"}],
	 "artifactRelationships":[],"schema":{"version":"16.0.0"},"descriptor":{"name":"syft"}}`
	stdout, stderr, err := runWasm(t, code, []byte(doc))
	if err != nil {
		t.Fatalf("%v: %s", err, stderr)
	}
	_, comps, _ := events(t, stdout)
	byName := map[string]map[string]any{}
	for _, c := range comps {
		byName[c["name"].(string)] = c
		if _, ok := c["component_type"]; ok {
			t.Errorf("%v: component_type %v emitted from Syft's package type", c["name"], c["component_type"])
		}
	}
	if got := byName["express"]["cpe"]; got != "cpe:2.3:a:expressjs:express:4.18.2:*:*:*:*:node.js:*:*" {
		t.Errorf("express cpe = %v", got)
	}
	if got := byName["debug"]["cpe"]; got != "cpe:2.3:a:debug:debug:4.3.4:*:*:*:*:*:*:*" {
		t.Errorf("debug cpe = %v", got)
	}
	if got, ok := byName["bare"]["cpe"]; ok {
		t.Errorf("bare cpe = %v, want it left out", got)
	}
}
