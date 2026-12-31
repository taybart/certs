package scheme

import "testing"

func TestGenerateDefaultCSRMultipleDNSNames(t *testing.T) {
	SetNoPw()

	dns := []string{"example.com", "www.example.com", "api.example.com"}
	cases := []struct {
		name   string
		scheme Scheme
	}{
		{"ecdsa256", NewECDSAScheme(256)},
		{"ed25519", NewEd25519Scheme(256)},
		{"rsa2048", NewRSAScheme(2048)},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, csr, err := c.scheme.GenerateDefaultCSR(dns)
			if err != nil {
				t.Fatalf("GenerateDefaultCSR: %v", err)
			}
			if len(csr.DNSNames) != len(dns) {
				t.Fatalf("expected %d DNS names, got %d", len(dns), len(csr.DNSNames))
			}
			for i, d := range dns {
				if csr.DNSNames[i] != d {
					t.Errorf("DNSNames[%d] = %q, want %q", i, csr.DNSNames[i], d)
				}
			}
			if csr.Subject.CommonName != dns[0] {
				t.Errorf("CommonName = %q, want %q", csr.Subject.CommonName, dns[0])
			}
		})
	}
}
