package manager

import (
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
)

type fakeDNS struct {
	records                []Record
	next, updates, deletes int
}

func (f *fakeDNS) List(ctx context.Context, name string) ([]Record, error) {
	var rs []Record
	for _, r := range f.records {
		if r.Name == name {
			rs = append(rs, r)
		}
	}
	return rs, nil
}
func (f *fakeDNS) Create(ctx context.Context, r Record) (Record, error) {
	f.next++
	r.ID = strconv.Itoa(f.next)
	f.records = append(f.records, r)
	return r, nil
}
func (f *fakeDNS) Update(ctx context.Context, r Record) (Record, error) {
	for i, old := range f.records {
		if old.ID == r.ID {
			f.records[i] = r
			f.updates++
			return r, nil
		}
	}
	return r, fmt.Errorf("missing record")
}
func (f *fakeDNS) Delete(ctx context.Context, id string) error {
	for i, r := range f.records {
		if r.ID == id {
			f.records = append(f.records[:i], f.records[i+1:]...)
			f.deletes++
			return nil
		}
	}
	return fmt.Errorf("missing record")
}

func TestSyncDNSOwnership(t *testing.T) {
	ctx := context.Background()
	st := State{DNS: map[string]DNSBinding{}}
	p := &fakeDNS{}
	want := Record{Name: "a.example.com", Type: "A", Content: "203.0.113.1", TTL: 600}
	b, err := SyncRecord(ctx, p, &st, "default", want)
	if err != nil || !b.Owned {
		t.Fatal(b, err)
	}
	st.DNS[bindingKey("default", want.Name, "A")] = b
	if _, err = SyncRecord(ctx, p, &st, "default", want); err != nil || p.next != 1 || p.updates != 0 {
		t.Fatal("not idempotent", err)
	}
	want.Content = "203.0.113.2"
	b, err = SyncRecord(ctx, p, &st, "default", want)
	if err != nil || p.updates != 1 || !b.Owned {
		t.Fatal(b, err)
	}
	st.DNS = map[string]DNSBinding{}
	b, err = SyncRecord(ctx, p, &st, "default", want)
	if err != nil || b.Owned {
		t.Fatal("external record claimed", err)
	}
	want.Content = "203.0.113.3"
	if _, err = SyncRecord(ctx, p, &st, "default", want); err == nil {
		t.Fatal("external record overwritten")
	}
	p.records = append(p.records, Record{ID: "cname", Name: want.Name, Type: "CNAME", Content: "other.example.com"})
	if _, err = SyncRecord(ctx, p, &st, "default", want); err == nil {
		t.Fatal("CNAME conflict accepted")
	}
}

func TestDNS01PreservesOtherTXT(t *testing.T) {
	t.Setenv("LEGO_DISABLE_CNAME_SUPPORT", "true")
	dns := &fakeDNS{records: []Record{{ID: "external", Name: "_acme-challenge.example.com", Type: "TXT", Content: "keep-me"}}}
	p := &dnsChallenge{ctx: context.Background(), provider: dns, zone: "example.com", created: map[string]Record{}}
	if err := p.Present("example.com", "one", "auth-one"); err != nil {
		t.Fatal(err)
	}
	if err := p.Present("example.com", "two", "auth-two"); err != nil {
		t.Fatal(err)
	}
	if len(dns.records) != 3 {
		t.Fatal(dns.records)
	}
	if err := p.CleanUp("example.com", "one", "auth-one"); err != nil {
		t.Fatal(err)
	}
	if len(dns.records) != 2 || dns.records[0].Content != "keep-me" {
		t.Fatal(dns.records)
	}
	if err := p.CleanUp("example.com", "two", "auth-two"); err != nil {
		t.Fatal(err)
	}
	if len(dns.records) != 1 || dns.records[0].ID != "external" {
		t.Fatal(dns.records)
	}
}

func TestCloudflareTransport(t *testing.T) {
	calls := 0
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.Header.Get("Authorization") != "Bearer test-token" {
			t.Error("missing token")
		}
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/zones":
			fmt.Fprint(w, `{"success":true,"result":[{"id":"zone-1","name":"example.com"}]}`)
		case r.URL.Path == "/zones/zone-1/dns_records" && r.Method == "GET":
			if r.URL.Query().Get("name") != "a.example.com" {
				t.Error(r.URL)
			}
			fmt.Fprint(w, `{"success":true,"result":[]}`)
		case r.URL.Path == "/zones/zone-1/dns_records" && r.Method == "POST":
			var rec Record
			json.NewDecoder(r.Body).Decode(&rec)
			if rec.TTL != 1 || !rec.Proxied {
				t.Error(rec)
			}
			rec.ID = "record-1"
			json.NewEncoder(w).Encode(map[string]any{"success": true, "result": rec})
		default:
			t.Error(r.Method, r.URL)
			http.NotFound(w, r)
		}
	}))
	defer s.Close()
	p := &provider{profile: Profile{Provider: "cloudflare", Zone: "example.com", Token: "test-token"}, client: s.Client(), endpoint: s.URL}
	if rs, err := p.List(context.Background(), "a.example.com"); err != nil || len(rs) != 0 {
		t.Fatal(rs, err)
	}
	if rec, err := p.Create(context.Background(), Record{Name: "a.example.com", Type: "A", Content: "203.0.113.1", Proxied: true}); err != nil || rec.ID != "record-1" {
		t.Fatal(rec, err)
	}
	if calls != 3 {
		t.Fatal(calls)
	}
}

func TestAliRPCSigningAndPagination(t *testing.T) {
	values := url.Values{"Action": {"DescribeDomainRecords"}, "DomainName": {"a b*.example.com"}, "Format": {"JSON"}}
	canonical := "Action%3DDescribeDomainRecords%26DomainName%3Da%2520b%252A.example.com%26Format%3DJSON"
	mac := hmac.New(sha1.New, []byte("secret&"))
	mac.Write([]byte("POST&%2F&" + canonical))
	if got, want := aliSignature(values, "secret"), base64.StdEncoding.EncodeToString(mac.Sum(nil)); got != want {
		t.Fatalf("%s != %s", got, want)
	}
	calls := 0
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.Method != "POST" || r.URL.RawQuery != "" {
			t.Error("credentials in URL or wrong method")
		}
		r.ParseForm()
		v := r.PostForm
		sig := v.Get("Signature")
		v.Del("Signature")
		if sig != aliSignature(v, "secret") {
			t.Error("signature")
		}
		if v.Get("SecurityToken") != "sts" || v.Get("AccessKeyId") != "id" {
			t.Error("missing credentials")
		}
		if v.Get("Action") == "DescribeDomainRecords" {
			page, _ := strconv.Atoi(v.Get("PageNumber"))
			batch := []map[string]any{}
			for i := (page - 1) * 100; i < page*100 && i < 101; i++ {
				batch = append(batch, map[string]any{"RecordId": strconv.Itoa(i), "RR": "a", "Type": "TXT", "Value": strconv.Itoa(i), "TTL": 600, "Status": "ENABLE", "Line": "default"})
			}
			json.NewEncoder(w).Encode(map[string]any{"TotalCount": 101, "DomainRecords": map[string]any{"Record": batch}})
		} else {
			if v.Get("Action") != "AddDomainRecord" || v.Get("RR") != "@" || v.Get("TTL") != "600" {
				t.Error(v)
			}
			fmt.Fprint(w, `{"RecordId":"new-id"}`)
		}
	}))
	defer s.Close()
	p := &provider{profile: Profile{Provider: "alidns", Zone: "example.com", AccessKeyID: "id", AccessKeySecret: "secret", SecurityToken: "sts"}, client: s.Client(), endpoint: s.URL}
	records, err := p.List(context.Background(), "a.example.com")
	if err != nil || len(records) != 101 || calls != 2 {
		t.Fatal(len(records), calls, err)
	}
	if r, err := p.Create(context.Background(), Record{Name: "example.com", Type: "A", Content: "203.0.113.1", TTL: 120}); err != nil || r.ID != "new-id" {
		t.Fatal(r, err)
	}
	if _, err = p.Create(context.Background(), Record{Name: "example.com", Type: "A", Proxied: true}); err == nil {
		t.Fatal("aliyun proxy accepted")
	}
}

func TestProviderErrorDoesNotLeakCredentials(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(403)
		fmt.Fprint(w, `{"success":false,"errors":[{"code":10000,"message":"secret-token"}]}`)
	}))
	defer s.Close()
	p := &provider{profile: Profile{Provider: "cloudflare", Zone: "example.com", Token: "secret-token"}, client: s.Client(), endpoint: s.URL, zoneID: "id"}
	_, err := p.List(context.Background(), "a.example.com")
	if err == nil || strings.Contains(err.Error(), "secret-token") {
		t.Fatal(err)
	}
}
