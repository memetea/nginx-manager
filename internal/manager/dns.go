package manager

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha1" // Alibaba Cloud RPC v1 protocol specifies HMAC-SHA1.
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

type Record struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Type    string `json:"type"`
	Content string `json:"content"`
	TTL     int    `json:"ttl"`
	Proxied bool   `json:"proxied"`
}

type DNSProvider interface {
	List(context.Context, string) ([]Record, error)
	Create(context.Context, Record) (Record, error)
	Update(context.Context, Record) (Record, error)
	Delete(context.Context, string) error
}

type provider struct {
	profile  Profile
	client   *http.Client
	endpoint string
	zoneID   string
}

func NewDNSProvider(p Profile) (DNSProvider, error) {
	if err := p.Validate(); err != nil {
		return nil, err
	}
	endpoint := "https://api.cloudflare.com/client/v4"
	if p.Provider == "alidns" {
		endpoint = "https://alidns.aliyuncs.com"
	}
	return &provider{profile: p, client: &http.Client{Timeout: 30 * time.Second}, endpoint: endpoint, zoneID: p.ZoneID}, nil
}

func (p *provider) cf(ctx context.Context, method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, p.endpoint+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+p.profile.Token)
	req.Header.Set("Content-Type", "application/json")
	res, err := p.client.Do(req)
	if err != nil {
		return fmt.Errorf("Cloudflare 请求失败（网络或超时）")
	}
	defer res.Body.Close()
	var data struct {
		Success bool            `json:"success"`
		Result  json.RawMessage `json:"result"`
		Errors  []struct {
			Code int `json:"code"`
		} `json:"errors"`
	}
	if err = json.NewDecoder(io.LimitReader(res.Body, 4<<20)).Decode(&data); err != nil {
		return fmt.Errorf("Cloudflare 响应无效（HTTP %d）", res.StatusCode)
	}
	if res.StatusCode >= 300 || !data.Success {
		return fmt.Errorf("Cloudflare API 失败（HTTP %d，错误码 %v）", res.StatusCode, data.Errors)
	}
	if out != nil {
		return json.Unmarshal(data.Result, out)
	}
	return nil
}

func (p *provider) cfZone(ctx context.Context) (string, error) {
	if p.zoneID != "" {
		return p.zoneID, nil
	}
	var zones []struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	}
	if err := p.cf(ctx, "GET", "/zones?name="+url.QueryEscape(p.profile.Zone), nil, &zones); err != nil {
		return "", err
	}
	if len(zones) != 1 || zones[0].Name != p.profile.Zone {
		return "", fmt.Errorf("Cloudflare 中未找到唯一的区域 %s", p.profile.Zone)
	}
	p.zoneID = zones[0].ID
	return p.zoneID, nil
}

// rpcEncode implements Alibaba RPC's RFC3986 percent encoding (spaces are %20).
func rpcEncode(s string) string { return strings.ReplaceAll(url.QueryEscape(s), "+", "%20") }
func aliSignature(values url.Values, secret string) string {
	canonical := values.Encode()
	canonical = strings.ReplaceAll(canonical, "+", "%20")
	mac := hmac.New(sha1.New, []byte(secret+"&"))
	mac.Write([]byte("POST&%2F&" + rpcEncode(canonical)))
	return base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

func (p *provider) ali(ctx context.Context, action string, params map[string]string, out any) error {
	v := url.Values{"Action": {action}, "Format": {"JSON"}, "Version": {"2015-01-09"}, "AccessKeyId": {p.profile.AccessKeyID}, "SignatureMethod": {"HMAC-SHA1"}, "SignatureVersion": {"1.0"}, "SignatureNonce": {RandomKey()}, "Timestamp": {time.Now().UTC().Format("2006-01-02T15:04:05Z")}}
	if p.profile.SecurityToken != "" {
		v.Set("SecurityToken", p.profile.SecurityToken)
	}
	for k, val := range params {
		v.Set(k, val)
	}
	v.Set("Signature", aliSignature(v, p.profile.AccessKeySecret))
	req, err := http.NewRequestWithContext(ctx, "POST", p.endpoint+"/", strings.NewReader(v.Encode()))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	res, err := p.client.Do(req)
	if err != nil {
		return fmt.Errorf("阿里云 DNS 请求失败（网络或超时）")
	}
	defer res.Body.Close()
	b, err := io.ReadAll(io.LimitReader(res.Body, 4<<20))
	if err != nil {
		return err
	}
	var failure struct {
		Code string `json:"Code"`
	}
	if err = json.Unmarshal(b, &failure); err != nil {
		return fmt.Errorf("阿里云 DNS 响应无效（HTTP %d）", res.StatusCode)
	}
	if res.StatusCode >= 300 || failure.Code != "" {
		return fmt.Errorf("阿里云 DNS API 失败（HTTP %d，错误码 %s）", res.StatusCode, failure.Code)
	}
	if out != nil {
		return json.Unmarshal(b, out)
	}
	return nil
}

func (p *provider) rr(name string) (string, error) {
	name = strings.TrimSuffix(name, ".")
	if !InZone(name, p.profile.Zone) {
		return "", fmt.Errorf("记录不属于配置的 DNS 区域 %s", p.profile.Zone)
	}
	if name == p.profile.Zone {
		return "@", nil
	}
	return strings.TrimSuffix(name, "."+p.profile.Zone), nil
}

func (p *provider) List(ctx context.Context, name string) ([]Record, error) {
	if _, err := p.rr(name); err != nil {
		return nil, err
	}
	var records []Record
	if p.profile.Provider == "cloudflare" {
		zone, err := p.cfZone(ctx)
		if err != nil {
			return nil, err
		}
		for page := 1; page <= 100; page++ {
			var batch []Record
			if err = p.cf(ctx, "GET", "/zones/"+url.PathEscape(zone)+"/dns_records?name="+url.QueryEscape(name)+"&per_page=100&page="+strconv.Itoa(page), nil, &batch); err != nil {
				return nil, err
			}
			records = append(records, batch...)
			if len(batch) < 100 {
				return records, nil
			}
		}
		return nil, fmt.Errorf("DNS 记录超过安全分页上限")
	}
	rr, _ := p.rr(name)
	for page := 1; page <= 100; page++ {
		var data struct {
			Total   int `json:"TotalCount"`
			Records struct {
				Record []struct {
					ID     string `json:"RecordId"`
					RR     string `json:"RR"`
					Type   string `json:"Type"`
					Value  string `json:"Value"`
					TTL    int    `json:"TTL"`
					Line   string `json:"Line"`
					Status string `json:"Status"`
				} `json:"Record"`
			} `json:"DomainRecords"`
		}
		if err := p.ali(ctx, "DescribeDomainRecords", map[string]string{"DomainName": p.profile.Zone, "RRKeyWord": rr, "SearchMode": "EXACT", "PageSize": "100", "PageNumber": strconv.Itoa(page)}, &data); err != nil {
			return nil, err
		}
		for _, r := range data.Records.Record {
			if r.RR != rr {
				continue
			}
			// Never silently modify split-horizon, weighted or disabled records.
			if r.Line != "" && r.Line != "default" || r.Status != "" && r.Status != "ENABLE" {
				return nil, fmt.Errorf("该名称存在非默认线路或禁用的 DNS 记录，请先在阿里云控制台处理")
			}
			records = append(records, Record{ID: r.ID, Name: name, Type: r.Type, Content: r.Value, TTL: r.TTL})
		}
		if page*100 >= data.Total {
			return records, nil
		}
	}
	return nil, fmt.Errorf("DNS 记录超过安全分页上限")
}

func (p *provider) Create(ctx context.Context, r Record) (Record, error) { return p.put(ctx, r, false) }
func (p *provider) Update(ctx context.Context, r Record) (Record, error) { return p.put(ctx, r, true) }
func (p *provider) put(ctx context.Context, r Record, update bool) (Record, error) {
	rr, err := p.rr(r.Name)
	if err != nil {
		return r, err
	}
	if r.Type != "A" && r.Type != "AAAA" && r.Type != "TXT" {
		return r, fmt.Errorf("不支持的记录类型")
	}
	if p.profile.Provider == "cloudflare" {
		zone, err := p.cfZone(ctx)
		if err != nil {
			return r, err
		}
		method := "POST"
		path := "/zones/" + url.PathEscape(zone) + "/dns_records"
		if update {
			method = "PATCH"
			path += "/" + url.PathEscape(r.ID)
		}
		if r.Proxied {
			r.TTL = 1
		} else if r.TTL < 60 {
			r.TTL = 120
		}
		var result Record
		body := map[string]any{"type": r.Type, "name": r.Name, "content": r.Content, "ttl": r.TTL, "proxied": r.Proxied}
		// Preserve comments/tags of an existing record by using PATCH.
		if !update {
			body["comment"] = "Managed by ngm"
		}
		err = p.cf(ctx, method, path, body, &result)
		if err == nil && result.ID == "" {
			err = fmt.Errorf("Cloudflare 未返回记录 ID")
		}
		return result, err
	}
	if r.Proxied {
		return r, fmt.Errorf("阿里云 DNS 不提供 Cloudflare 代理开关")
	}
	if r.TTL < 600 {
		r.TTL = 600
	}
	params := map[string]string{"RR": rr, "Type": r.Type, "Value": r.Content, "TTL": strconv.Itoa(r.TTL)}
	action := "AddDomainRecord"
	if update {
		action = "UpdateDomainRecord"
		params["RecordId"] = r.ID
	} else {
		params["DomainName"] = p.profile.Zone
	}
	var out struct {
		RecordID string `json:"RecordId"`
	}
	err = p.ali(ctx, action, params, &out)
	r.ID = out.RecordID
	if err == nil && r.ID == "" {
		err = fmt.Errorf("阿里云未返回记录 ID")
	}
	return r, err
}

func (p *provider) Delete(ctx context.Context, id string) error {
	if id == "" {
		return fmt.Errorf("缺少记录 ID")
	}
	if p.profile.Provider == "cloudflare" {
		zone, err := p.cfZone(ctx)
		if err != nil {
			return err
		}
		return p.cf(ctx, "DELETE", "/zones/"+url.PathEscape(zone)+"/dns_records/"+url.PathEscape(id), nil, nil)
	}
	return p.ali(ctx, "DeleteDomainRecord", map[string]string{"RecordId": id}, nil)
}

func bindingKey(profile, name, typ string) string { return profile + "/" + name + "/" + typ }

// SyncRecord never takes over or updates an unmanaged record, even on retry.
// Matching external records are referenced with Owned=false and are never deleted.
func SyncRecord(ctx context.Context, p DNSProvider, st *State, profile string, want Record) (DNSBinding, error) {
	key := bindingKey(profile, want.Name, want.Type)
	old, known := st.DNS[key]
	records, err := p.List(ctx, want.Name)
	if err != nil {
		return DNSBinding{}, err
	}
	var matches []Record
	for _, r := range records {
		if r.Type == "CNAME" {
			return DNSBinding{}, fmt.Errorf("域名存在 CNAME 记录，请先处理冲突")
		}
		if r.Type == want.Type {
			matches = append(matches, r)
		}
	}
	if len(matches) > 1 {
		return DNSBinding{}, fmt.Errorf("域名存在多条 %s 记录，拒绝自动覆盖", want.Type)
	}
	if len(matches) == 1 {
		r := matches[0]
		owned := known && old.Owned && old.Record.ID == r.ID
		if r.Content == want.Content && r.Proxied == want.Proxied {
			return DNSBinding{Profile: profile, Record: r, Owned: owned}, nil
		}
		if !owned {
			return DNSBinding{}, fmt.Errorf("已有 DNS 记录与目标不符且不由 ngm 管理，请先在 DNS 控制台处理")
		}
		want.ID = r.ID
		updated, err := p.Update(ctx, want)
		return DNSBinding{Profile: profile, Record: updated, Owned: true}, err
	}
	r, err := p.Create(ctx, want)
	return DNSBinding{Profile: profile, Record: r, Owned: true}, err
}
