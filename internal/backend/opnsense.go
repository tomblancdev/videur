package backend

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/tomblancdev/videur/internal/config"
)

// OPNsense writes into a firewall alias through the alias *utility* API.
//
// The credential this needs is one privilege: `page-firewall-alias-edit`,
// which matches `api/firewall/alias_util/*` and nothing else. An API user
// holding it can change what is INSIDE an alias and cannot create one,
// delete one, redefine one, or touch a rule, an interface or any other part
// of the firewall. That is the ceiling, and it is enforced by the router
// rather than by anything in this program.
//
// An alias carries no per-entry metadata — the utility returns bare
// addresses — so a lease's expiry cannot be written beside it here. On this
// backend the projection is the only thing that keeps the set honest, which
// is why an operator's dead-man should flush the alias rather than try to
// read expiries out of it.
type OPNsense struct {
	name   string
	base   string
	key    string
	secret string
	client *http.Client
}

// NewOPNsense builds the driver from its configuration.
func NewOPNsense(name string, c config.Backend) (*OPNsense, error) {
	if c.URL == "" {
		return nil, fmt.Errorf("backend %s: url is required", name)
	}
	key, secret, err := config.ReadCredentials(c.CredentialsFile)
	if err != nil {
		return nil, fmt.Errorf("backend %s: %w", name, err)
	}
	tr := &http.Transport{}
	if c.Insecure {
		// A firewall's GUI usually presents its own certificate. Trusting it
		// blindly is a deliberate, declared choice in the operator's config,
		// never a default this program makes for them.
		tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true} //nolint:gosec // opt-in per backend
	}
	timeout := c.Timeout.D()
	if timeout == 0 {
		timeout = 20 * time.Second
	}
	return &OPNsense{
		name:   name,
		base:   strings.TrimRight(c.URL, "/"),
		key:    key,
		secret: secret,
		client: &http.Client{Transport: tr, Timeout: timeout},
	}, nil
}

func (o *OPNsense) Name() string   { return o.name }
func (o *OPNsense) Driver() string { return "opnsense-alias" }
func (o *OPNsense) Comments() bool { return false }

func (o *OPNsense) call(ctx context.Context, method, path string, body any, out any) error {
	var rdr io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rdr = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, o.base+path, rdr)
	if err != nil {
		return err
	}
	req.SetBasicAuth(o.key, o.secret)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := o.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		// A 403 here almost always means the API user is missing
		// page-diagnostics-tables. Anything else is a different problem, and
		// saying "you need a privilege" about a 500 sends the reader down
		// the wrong path for a while — it did exactly that here.
		hint := ""
		if resp.StatusCode == http.StatusForbidden {
			hint = " — the API user needs page-diagnostics-tables (alias_util)"
		}
		return fmt.Errorf("%s %s: http %d%s: %s",
			method, path, resp.StatusCode, hint, strings.TrimSpace(string(raw)))
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(raw, out)
}

type aliasRows struct {
	Rows []struct {
		IP string `json:"ip"`
	} `json:"rows"`
}

type aliasStatus struct {
	Status string `json:"status"`
}

// List reads the alias's current entries.
func (o *OPNsense) List(ctx context.Context, set string) ([]Entry, error) {
	var rows aliasRows
	if err := o.call(ctx, http.MethodGet, "/api/firewall/alias_util/list/"+url.PathEscape(set), nil, &rows); err != nil {
		return nil, fmt.Errorf("%s: list %s: %w", o.name, set, err)
	}
	out := make([]Entry, 0, len(rows.Rows))
	for _, r := range rows.Rows {
		if strings.TrimSpace(r.IP) != "" {
			out = append(out, Entry{Addr: r.IP})
		}
	}
	return out, nil
}

// Add puts one address into the alias. The comment is dropped: the utility
// has nowhere to keep it.
func (o *OPNsense) Add(ctx context.Context, set string, e Entry) error {
	return o.mutate(ctx, "add", set, e.Addr)
}

// Del takes one address out.
func (o *OPNsense) Del(ctx context.Context, set, addr string) error {
	return o.mutate(ctx, "delete", set, addr)
}

// hostForm reduces a single-host prefix to a bare address.
//
// The alias utility REFUSES "192.0.2.5/32" with an HTTP 500 and
// "Unexpected error, check log for details", while "192.0.2.5" is accepted —
// read live against a 26.7 router. A lease's source is normalised to a
// prefix everywhere else in this program (so that two spellings of one host
// cannot both be present), which means the store's own form is exactly the
// one this API rejects. Real networks are sent as written.
func hostForm(s string) string {
	p, err := parse(s)
	if err != nil {
		return s
	}
	if p.Bits() == p.Addr().BitLen() {
		return p.Addr().String()
	}
	return p.String()
}

func (o *OPNsense) mutate(ctx context.Context, verb, set, addr string) error {
	var st aliasStatus
	body := map[string]string{"address": hostForm(addr)}
	path := "/api/firewall/alias_util/" + verb + "/" + url.PathEscape(set)
	if err := o.call(ctx, http.MethodPost, path, body, &st); err != nil {
		return fmt.Errorf("%s: %s %s in %s: %w", o.name, verb, addr, set, err)
	}
	// The utility answers 200 with a status field; "failed" there is a real
	// failure that would otherwise pass silently.
	if s := strings.ToLower(strings.TrimSpace(st.Status)); s != "" && s != "done" && s != "ok" {
		return fmt.Errorf("%s: %s %s in %s: router said %q", o.name, verb, addr, set, st.Status)
	}
	return nil
}
