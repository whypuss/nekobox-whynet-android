// SPDX-License-Identifier: GPL-3.0-or-later
package whynetbridge_test

import (
	"testing"

	"nekobox-mac/internal/configbuilder"
	"nekobox-mac/internal/parser"
	"nekobox-mac/internal/store"
)

func TestWhyNetURIParsingAndConfigBuilder(t *testing.T) {
	raw := "whynet://mysecret123@1.2.3.4:8443?mode=hybrid&sni=www.cloudflare.com&insecure=1&pinSHA256=deadbeef&up=100&down=200#MyWhyNet"
	prof, err := parser.ParseURI(raw)
	if err != nil {
		t.Fatalf("ParseURI: %v", err)
	}
	if prof.Type != "whynet" || prof.Address != "1.2.3.4" || prof.Port != 8443 || prof.Name != "MyWhyNet" {
		t.Fatalf("unexpected profile: %+v", prof)
	}
	exported := parser.ExportShareURI(prof)
	if exported == "" {
		t.Fatal("ExportShareURI returned empty")
	}

	st := store.State{
		Settings:   store.DefaultSettings(),
		AppProxy:   store.DefaultAppProxy(),
		PowerSaver: store.DefaultPowerSaver(),
	}
	cfg, err := configbuilder.BuildSingBoxConfig(st, prof, configbuilder.BuildOptions{
		ForTest: true,
	})
	if err != nil {
		t.Fatalf("BuildSingBoxConfig: %v", err)
	}
	if len(cfg) == 0 {
		t.Fatal("empty sing-box config")
	}
}
