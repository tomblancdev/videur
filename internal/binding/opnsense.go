package binding

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/tomblancdev/videur/internal/config"
)

// OPNsenseARP reads the router's own neighbour table.
//
// The privilege this needs is `page-diagnostics-arptable`, which matches
// `api/diagnostics/interface/get_arp*` and `search_arp*` — reads, and only
// reads. Note the spelling: OPNsense also answers the camelCase `getArp`,
// but the ACL matches only the snake_case form, so a correctly-scoped
// credential gets a 403 from the alias and a working answer from the other
// one. Read live 2026-08-26 rather than assumed; the difference is a
// forbidden that looks exactly like a missing privilege. The DHCP lease table would answer a similar question, but its
// privilege also grants write access to the DHCP service, and a lease says
// what was handed out while the neighbour table says what is actually
// answering. The weaker credential is also the stronger claim.
type OPNsenseARP struct {
	name   string
	base   string
	key    string
	secret string
	client *http.Client
}

// NewOPNsenseARP builds the verifier from its configuration.
func NewOPNsenseARP(name string, c config.Verifier) (*OPNsenseARP, error) {
	if c.URL == "" {
		return nil, fmt.Errorf("verifier %s: url is required", name)
	}
	key, secret, err := config.ReadCredentials(c.CredentialsFile)
	if err != nil {
		return nil, fmt.Errorf("verifier %s: %w", name, err)
	}
	tr := &http.Transport{}
	if c.Insecure {
		tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true} //nolint:gosec // opt-in per verifier
	}
	return &OPNsenseARP{
		name: name, base: strings.TrimRight(c.URL, "/"), key: key, secret: secret,
		client: &http.Client{Transport: tr, Timeout: 15 * time.Second},
	}, nil
}

func (o *OPNsenseARP) Name() string   { return o.name }
func (o *OPNsenseARP) Driver() string { return "opnsense-arp" }

type arpRow struct {
	MAC      string `json:"mac"`
	IP       string `json:"ip"`
	Intf     string `json:"intf"`
	IntfDesc string `json:"intf_description"`
	Expired  bool   `json:"expired"`
}

// Lookup finds the address in the neighbour table.
func (o *OPNsenseARP) Lookup(ctx context.Context, addr string) (string, string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, o.base+"/api/diagnostics/interface/get_arp", nil)
	if err != nil {
		return "", "", err
	}
	req.SetBasicAuth(o.key, o.secret)
	resp, err := o.client.Do(req)
	if err != nil {
		return "", "", err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return "", "", err
	}
	if resp.StatusCode != http.StatusOK {
		return "", "", fmt.Errorf("%s: arp table (get_arp): http %d — the API user needs page-diagnostics-arptable: %s",
			o.name, resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	var rows []arpRow
	if err := json.Unmarshal(raw, &rows); err != nil {
		return "", "", fmt.Errorf("%s: arp table: %w", o.name, err)
	}
	want := strings.TrimSpace(strings.TrimSuffix(addr, "/32"))
	for _, r := range rows {
		if r.Expired || r.IP != want {
			continue
		}
		iface := r.IntfDesc
		if iface == "" {
			iface = r.Intf
		}
		return r.MAC, iface, nil
	}
	return "", "", ErrNotFound
}
