package mobile

import (
	"strings"
	"testing"
)

func TestParseTailscaleStatusJSON(t *testing.T) {
	raw := `{
	  "BackendState": "Running",
	  "CertDomains": ["workstation.tail1234.ts.net"],
	  "MagicDNSSuffix": "tail1234.ts.net",
	  "CurrentTailnet": {
	    "MagicDNSEnabled": true,
	    "MagicDNSSuffix": "tail1234.ts.net"
	  },
	  "Self": {
	    "DNSName": "workstation.tail1234.ts.net.",
	    "UserID": 42
	  },
	  "User": {
	    "42": {
	      "LoginName": "owner@example.com"
	    }
	  },
	  "Peer": {
	    "nodekey:1": { "HostName": "pixel-phone", "DNSName": "pixel-phone.tail1234.ts.net.", "OS": "android", "Online": false },
	    "nodekey:2": { "HostName": "owner-iphone", "DNSName": "owner-iphone.tail1234.ts.net.", "OS": "iOS", "Online": true },
	    "nodekey:3": { "HostName": "build-linux", "DNSName": "build-linux.tail1234.ts.net.", "OS": "linux", "Online": true }
	  }
	}`
	st, err := ParseTailscaleStatusJSON([]byte(raw))
	if err != nil {
		t.Fatalf("ParseTailscaleStatusJSON failed: %v", err)
	}
	if !st.Installed || !st.Running || !st.MagicDNSEnabled || !st.HTTPSEnabled {
		t.Fatalf("expected installed+running+magicdns+https, got %+v", st)
	}
	if st.SelfHost != "workstation.tail1234.ts.net" {
		t.Fatalf("unexpected SelfHost: %q", st.SelfHost)
	}
	if st.LoginName != "owner@example.com" {
		t.Fatalf("unexpected LoginName: %q", st.LoginName)
	}
	if st.TotalPeers != 3 || len(st.MobilePeers) != 2 {
		t.Fatalf("expected 3 total peers and 2 mobile peers, got total=%d mobile=%+v", st.TotalPeers, st.MobilePeers)
	}
	if st.MobilePeers[0].HostName != "owner-iphone" || !st.MobilePeers[0].Online {
		t.Fatalf("expected online mobile peer sorted first, got %+v", st.MobilePeers)
	}

	// NeedsLogin with missing CertDomains and disabled MagicDNS
	rawGap := `{
	  "BackendState": "NeedsLogin",
	  "CertDomains": [],
	  "CurrentTailnet": { "MagicDNSEnabled": false },
	  "Self": { "DNSName": "box.tail1234.ts.net." }
	}`
	gap, err := ParseTailscaleStatusJSON([]byte(rawGap))
	if err != nil {
		t.Fatalf("ParseTailscaleStatusJSON(gap) failed: %v", err)
	}
	if gap.Running || gap.MagicDNSEnabled || gap.HTTPSEnabled || len(gap.MobilePeers) != 0 {
		t.Fatalf("expected gap flags all false, got %+v", gap)
	}
}

func TestParseTailscaleServeStatusJSON(t *testing.T) {
	rawActive := `{
	  "TCP": { "443": { "HTTPS": true } },
	  "Web": {
	    "workstation.tail1234.ts.net:443": {
	      "Handlers": {
	        "/": { "Proxy": "http://127.0.0.1:4244" }
	      }
	    }
	  }
	}`
	st, err := ParseTailscaleServeStatusJSON([]byte(rawActive), "workstation.tail1234.ts.net", "http://127.0.0.1:4244")
	if err != nil {
		t.Fatalf("ParseTailscaleServeStatusJSON failed: %v", err)
	}
	if !st.Active || st.FunnelEnabled {
		t.Fatalf("expected Active=true FunnelEnabled=false, got %+v", st)
	}

	// Wrong target port should not count as active
	stWrong, err := ParseTailscaleServeStatusJSON([]byte(rawActive), "workstation.tail1234.ts.net", "http://127.0.0.1:4242")
	if err != nil || stWrong.Active {
		t.Fatalf("expected Active=false for mismatched target, got %+v err=%v", stWrong, err)
	}

	// Funnel flag detection
	rawFunnel := `{
	  "AllowFunnel": { "workstation.tail1234.ts.net:443": true },
	  "Web": {
	    "workstation.tail1234.ts.net:443": {
	      "Handlers": { "/": { "Proxy": "http://localhost:4244" } }
	    }
	  }
	}`
	stFunnel, err := ParseTailscaleServeStatusJSON([]byte(rawFunnel), "workstation.tail1234.ts.net", "http://127.0.0.1:4244")
	if err != nil {
		t.Fatalf("ParseTailscaleServeStatusJSON(funnel) failed: %v", err)
	}
	if !stFunnel.Active || !stFunnel.FunnelEnabled {
		t.Fatalf("expected localhost normalization match + FunnelEnabled=true, got %+v", stFunnel)
	}

	// Empty output is valid inactive state
	stEmpty, err := ParseTailscaleServeStatusJSON([]byte("{}"), "workstation.tail1234.ts.net", "http://127.0.0.1:4244")
	if err != nil || stEmpty.Active || stEmpty.FunnelEnabled {
		t.Fatalf("expected clean inactive state for empty JSON, got %+v err=%v", stEmpty, err)
	}
}

func TestTailscaleInstallCommand(t *testing.T) {
	if !strings.Contains(TailscaleInstallCommand("linux"), "tailscale.com/install.sh") {
		t.Fatalf("unexpected linux install command: %q", TailscaleInstallCommand("linux"))
	}
	if !strings.Contains(TailscaleInstallCommand("darwin"), "brew install --cask tailscale") {
		t.Fatalf("unexpected darwin install command: %q", TailscaleInstallCommand("darwin"))
	}
}
