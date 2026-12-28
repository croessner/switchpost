package jmapserver

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/croessner/switchpost/internal/timing"
)

// mailStore is the JMAP server that keeps the users' mail. Every request carries
// the credentials of the user who asked, and goes to the configured origin.
type mailStore struct {
	session *url.URL
	client  *http.Client
	timeout time.Duration

	mu   sync.Mutex
	seen map[string]storeSession // by account
}

// storeSession is what the service needs of a user's session there.
type storeSession struct {
	account       string // the user's account ID for mail
	api, download string // path and query; download is a template
	at            time.Time
}

const (
	storeSessionAge   = 5 * time.Minute
	maxStoreSessions  = 4096
	maxStoreAnswer    = 4 << 20
	storeUserAgent    = "switchpost-jmap"
	contentTypeJSON   = "application/json"
	implicitSetCallID = "0"
)

var (
	errMailStore      = errors.New("the mail store does not answer")
	errMailStoreLogin = errors.New("the mail store refused the user's credentials")
	errNoEmail        = errors.New("no such Email")
	errMessageSize    = errors.New("the message is larger than allowed")
	errOpenChange     = errors.New("the mail store may have made the change")
)

func newMailStore(session string, tc *tls.Config, timeout time.Duration) (*mailStore, error) {
	u, err := url.Parse(session)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
		return nil, errors.New("jmap.session_url is no https URL")
	}

	return &mailStore{
		session: u, timeout: timeout, seen: map[string]storeSession{},
		client: &http.Client{
			Transport: &http.Transport{TLSClientConfig: tc, Proxy: nil, ForceAttemptHTTP2: true, MaxIdleConnsPerHost: 16, IdleConnTimeout: 90 * time.Second},
			// A redirect could carry the credentials elsewhere.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}, nil
}

func (m *mailStore) close() { m.client.CloseIdleConnections() }

// do sends a request with the user's credentials to a path of the configured
// origin and returns the body, at most limit octets of it.
func (m *mailStore) do(ctx context.Context, u *user, operation, method, target string, body []byte, limit int64) (_ []byte, err error) {
	ctx, op := timing.Start(ctx, timing.JMAPStore, operation)
	defer func() { op.End(timing.Result(err)) }()

	ctx, cancel := context.WithTimeout(ctx, m.timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, method, m.session.Scheme+"://"+m.session.Host+target, bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("%w: a URL of its session cannot be used", errMailStore)
	}

	req.Header.Set("Authorization", u.authorization)
	req.Header.Set("User-Agent", storeUserAgent)

	if method == http.MethodPost {
		req.Header.Set("Content-Type", contentTypeJSON)
	}

	resp, err := m.client.Do(req)
	if err != nil {
		return nil, errMailStore // the error may quote the URL
	}
	defer resp.Body.Close()

	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusUnauthorized, http.StatusForbidden:
		return nil, errMailStoreLogin
	case http.StatusNotFound:
		return nil, errNoEmail
	default:
		return nil, fmt.Errorf("%w: status %d", errMailStore, resp.StatusCode)
	}

	raw, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))

	switch {
	case err != nil:
		return nil, errMailStore
	case int64(len(raw)) > limit:
		return nil, errMessageSize
	}

	return raw, nil
}

// localPart is the path and query of a URL or template: the origin it names is
// not used. A relative reference needs a leading slash.
func localPart(v string) (string, bool) {
	if _, rest, ok := strings.Cut(v, "://"); ok {
		i := strings.IndexByte(rest, '/')
		if i < 0 {
			return "", false
		}

		v = rest[i:]
	}

	return v, strings.HasPrefix(v, "/") && !strings.HasPrefix(v, "//") && !strings.ContainsAny(v, "#\\\r\n ")
}

// open returns the user's session at the mail store, from memory if fresh is
// false.
func (m *mailStore) open(ctx context.Context, u *user, fresh bool) (storeSession, error) {
	m.mu.Lock()
	s, ok := m.seen[u.account]
	m.mu.Unlock()

	if ok && !fresh && time.Since(s.at) < storeSessionAge {
		return s, nil
	}

	raw, err := m.do(ctx, u, "session", http.MethodGet, m.session.RequestURI(), nil, maxStoreAnswer)
	if errors.Is(err, errNoEmail) || errors.Is(err, errMessageSize) {
		err = errMailStore
	}

	if err != nil {
		return s, err
	}

	var doc struct {
		Primary  map[string]string `json:"primaryAccounts"`
		API      string            `json:"apiUrl"`
		Download string            `json:"downloadUrl"`
	}

	if json.Unmarshal(raw, &doc) != nil || doc.Primary[capMail] == "" {
		return s, fmt.Errorf("%w: its session names no account for mail", errMailStore)
	}

	s = storeSession{account: doc.Primary[capMail], at: time.Now()}

	var ok1, ok2 bool

	s.api, ok1 = localPart(doc.API)
	s.download, ok2 = localPart(doc.Download)

	if !ok1 || !ok2 {
		return s, fmt.Errorf("%w: its session names no usable URLs", errMailStore)
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	if len(m.seen) >= maxStoreSessions {
		clear(m.seen)
	}

	m.seen[u.account] = s

	return s, nil
}

// age is when the user's session was last read.
func (m *mailStore) age(account string) time.Time {
	m.mu.Lock()
	defer m.mu.Unlock()

	return m.seen[account].at
}

// call sends method calls and returns their responses.
func (m *mailStore) call(ctx context.Context, u *user, s storeSession, calls []invocation, created map[string]string) ([]invocation, error) {
	body, err := json.Marshal(request{Using: []string{capCore, capMail}, MethodCalls: calls, CreatedIDs: created})
	if err != nil {
		return nil, err
	}

	raw, err := m.do(ctx, u, calls[0].Name, http.MethodPost, s.api, body, maxStoreAnswer)
	if err != nil {
		return nil, err
	}

	var out response
	if json.Unmarshal(raw, &out) != nil || len(out.MethodResponses) == 0 {
		return nil, fmt.Errorf("%w: its answer is no JMAP response", errMailStore)
	}

	return out.MethodResponses, nil
}

// email is a message as the mail store has it.
type email struct {
	ID       string `json:"id"`
	BlobID   string `json:"blobId"`
	ThreadID string `json:"threadId"`
	Size     int64  `json:"size"`
}

// message reads an Email the user may read and its content.
func (m *mailStore) message(ctx context.Context, u *user, account, id string, limit int64) (email, []byte, error) {
	s, err := m.open(ctx, u, false)
	if err != nil {
		return email{}, nil, err
	}

	args, err := json.Marshal(map[string]any{"accountId": account, "ids": []string{id}, "properties": []string{"id", "blobId", "threadId", "size"}})
	if err != nil {
		return email{}, nil, err
	}

	res, err := m.call(ctx, u, s, []invocation{{"Email/get", args, "0"}}, nil)
	if err != nil {
		if errors.Is(err, errNoEmail) || errors.Is(err, errMessageSize) {
			err = errMailStore
		}

		return email{}, nil, err
	}

	var got struct {
		List []email `json:"list"`
	}

	switch {
	case res[0].Name != "Email/get" || json.Unmarshal(res[0].Args, &got) != nil:
		return email{}, nil, fmt.Errorf("%w: Email/get failed", errMailStore)
	case len(got.List) != 1 || got.List[0].ID != id:
		return email{}, nil, errNoEmail
	case got.List[0].Size > limit:
		return email{}, nil, errMessageSize
	}

	e := got.List[0]
	target := strings.NewReplacer("{accountId}", url.PathEscape(account), "{blobId}", url.PathEscape(e.BlobID), "{name}", "message.eml", "{type}", "message%2Frfc822").Replace(s.download)

	raw, err := m.do(ctx, u, "download", http.MethodGet, target, nil, limit)
	if err != nil {
		return e, nil, err
	}

	if raw = wireForm(raw); int64(len(raw)) > limit {
		return e, nil, errMessageSize
	}

	return e, raw, nil
}

// change runs an Email/set and returns its response. errOpenChange means that
// the change may have happened.
func (m *mailStore) change(ctx context.Context, u *user, account string, update map[string]object, destroy []string, created map[string]string) (invocation, error) {
	s, err := m.open(ctx, u, false)
	if err != nil {
		return invocation{}, err
	}

	set := map[string]any{"accountId": account}
	if len(update) > 0 {
		set["update"] = update
	}

	if len(destroy) > 0 {
		set["destroy"] = destroy
	}

	args, err := json.Marshal(set)
	if err != nil {
		return invocation{}, err
	}

	// An empty map would make the store return the IDs it created: none here.
	res, err := m.call(ctx, u, s, []invocation{{"Email/set", args, implicitSetCallID}}, created)
	if errors.Is(err, errMailStoreLogin) {
		return invocation{}, err
	}

	if err != nil || res[0].Name != "Email/set" && res[0].Name != "error" {
		return invocation{}, errOpenChange
	}

	return res[0], nil
}
