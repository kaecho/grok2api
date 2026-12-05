package egress

import (
	"slices"
	"testing"

	"github.com/chenyme/grok2api/backend/internal/domain/account"
)

func TestSupportsScopePreservesPrimaryAndResourceCompatibility(t *testing.T) {
	tests := []struct {
		name               string
		nodeScope, request Scope
		want               bool
	}{
		{name: "exact Console asset", nodeScope: ScopeConsoleAsset, request: ScopeConsoleAsset, want: true},
		{name: "Console serves Console asset", nodeScope: ScopeConsole, request: ScopeConsoleAsset, want: true},
		{name: "Web serves Console asset", nodeScope: ScopeWeb, request: ScopeConsoleAsset, want: true},
		{name: "Web serves Web asset", nodeScope: ScopeWeb, request: ScopeWebAsset, want: true},
		{name: "Console asset does not serve primary Console", nodeScope: ScopeConsoleAsset, request: ScopeConsole, want: false},
		{name: "Web asset does not serve primary Web", nodeScope: ScopeWebAsset, request: ScopeWeb, want: false},
		{name: "Build remains isolated", nodeScope: ScopeBuild, request: ScopeConsoleAsset, want: false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := SupportsScope(test.nodeScope, test.request); got != test.want {
				t.Fatalf("SupportsScope(%q, %q) = %v, want %v", test.nodeScope, test.request, got, test.want)
			}
		})
	}
}

func TestProviderScopeMapping(t *testing.T) {
	scopeCases := []struct {
		scope        Scope
		wantProvider account.Provider
		wantOK       bool
	}{
		{scope: ScopeBuild, wantProvider: account.ProviderBuild, wantOK: true},
		{scope: ScopeWeb, wantProvider: account.ProviderWeb, wantOK: true},
		{scope: ScopeWebAsset, wantProvider: account.ProviderWeb, wantOK: true},
		{scope: ScopeConsole, wantProvider: account.ProviderConsole, wantOK: true},
		{scope: ScopeConsoleAsset, wantProvider: account.ProviderConsole, wantOK: true},
		{scope: Scope(""), wantProvider: "", wantOK: false},
		{scope: Scope("unknown"), wantProvider: "", wantOK: false},
	}
	for _, tc := range scopeCases {
		got, ok := ProviderForScope(tc.scope)
		if got != tc.wantProvider || ok != tc.wantOK {
			t.Fatalf("ProviderForScope(%q) = (%q, %v), want (%q, %v)", tc.scope, got, ok, tc.wantProvider, tc.wantOK)
		}
	}

	providerCases := []struct {
		provider   account.Provider
		wantScopes []Scope
	}{
		{provider: account.ProviderBuild, wantScopes: []Scope{ScopeBuild}},
		{provider: account.ProviderWeb, wantScopes: []Scope{ScopeWeb, ScopeWebAsset}},
		{provider: account.ProviderConsole, wantScopes: []Scope{ScopeConsole, ScopeConsoleAsset}},
		{provider: account.Provider("unknown"), wantScopes: nil},
	}
	for _, tc := range providerCases {
		got := ScopesForProvider(tc.provider)
		if !slices.Equal(got, tc.wantScopes) {
			t.Fatalf("ScopesForProvider(%q) = %v, want %v", tc.provider, got, tc.wantScopes)
		}
	}
}
