package source

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const rangeChunkSize = 64 * 1024

// SanitizeURI redacts embedded passwords (user:***@host) and strips query tokens (?sig=..., ?X-Amz-Signature=...)
// before a URI is written to piism.yaml, reports, SARIF, or stderr error messages — even if the URI fails url.Parse.
func SanitizeURI(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if !strings.Contains(trimmed, "://") {
		return trimmed
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return sanitizeMalformedURI(trimmed)
	}
	if u.User != nil {
		if _, hasPass := u.User.Password(); hasPass {
			u.User = url.UserPassword(u.User.Username(), "***")
		}
	}
	u.RawQuery = ""
	u.Fragment = ""
	return u.String()
}

func sanitizeMalformedURI(raw string) string {
	s := raw
	if q := strings.IndexAny(s, "?#"); q >= 0 {
		s = s[:q]
	}
	if scheme := strings.Index(s, "://"); scheme >= 0 {
		rest := s[scheme+3:]
		if at := strings.LastIndex(rest, "@"); at >= 0 {
			creds := rest[:at]
			if colon := strings.Index(creds, ":"); colon >= 0 {
				s = s[:scheme+3] + creds[:colon+1] + "***" + rest[at:]
			}
		}
	}
	return s
}

func newStreamingHTTPClient() *http.Client {
	return &http.Client{
		Transport: &http.Transport{
			DialContext: (&net.Dialer{
				Timeout:   15 * time.Second,
				KeepAlive: 30 * time.Second,
			}).DialContext,
			TLSHandshakeTimeout:   15 * time.Second,
			ResponseHeaderTimeout: 30 * time.Second,
			IdleConnTimeout:       90 * time.Second,
		},
	}
}

func sanitizeNetErr(err error) error {
	if err == nil {
		return nil
	}
	if ue, ok := err.(*url.Error); ok {
		return fmt.Errorf("%s %s: %w", ue.Op, SanitizeURI(ue.URL), ue.Err)
	}
	return err
}

// IsRemoteURI returns true if target points to a cloud object or HTTP(S) URL.
func IsRemoteURI(target string) bool {
	low := strings.ToLower(strings.TrimSpace(target))
	return strings.HasPrefix(low, "s3://") ||
		strings.HasPrefix(low, "gs://") ||
		strings.HasPrefix(low, "az://") ||
		strings.HasPrefix(low, "http://") ||
		strings.HasPrefix(low, "https://")
}

// RemoteLogicalPath extracts the logical object path from a remote URI for format detection.
func RemoteLogicalPath(rawURI string) string {
	u, err := url.Parse(strings.TrimSpace(rawURI))
	if err != nil {
		return rawURI
	}
	return strings.TrimPrefix(u.Path, "/")
}

// OpenRemote streams an object from S3 (SigV4), Google Cloud Storage (gs://),
// Azure Blob Storage (az://), or direct HTTP(S) presigned URLs without heavy cloud SDKs.
// Returns the open body stream and the logical filename (used for format auto-detection).
func OpenRemote(ctx context.Context, rawURI string) (io.ReadCloser, string, error) {
	// Use dial/header timeouts without a whole-body deadline so large streaming cloud scans (>60s) succeed.
	client := newStreamingHTTPClient()
	req, logicalName, err := buildRemoteRequest(ctx, http.MethodGet, rawURI)
	if err != nil {
		return nil, "", err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, "", fmt.Errorf("fetching %s: %w", SanitizeURI(rawURI), sanitizeNetErr(err))
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		_ = resp.Body.Close()
		return nil, "", remoteHTTPError(rawURI, resp.StatusCode)
	}
	return resp.Body, logicalName, nil
}

// RemoteRangeReader implements io.ReaderAt over HTTP Range requests (RFC 9110) for cloud
// Parquet files (s3://, gs://, az://, http(s)://), fetching only the Parquet footer and
// needed row-group byte ranges instead of downloading the entire object into RAM.
type RemoteRangeReader struct {
	ctx           context.Context
	client        *http.Client
	rawURI        string
	size          int64
	etag          string
	mu            sync.Mutex
	cacheStart    int64
	cacheData     []byte
	fallback      *bytes.Reader
	bytesFetched  atomic.Int64
	rangeRequests atomic.Int64
}

// BytesFetched returns the cumulative bytes downloaded over HTTP so callers/tests can verify partial fetches.
func (r *RemoteRangeReader) BytesFetched() int64 { return r.bytesFetched.Load() }

// RangeRequests returns the number of HTTP Range GET requests issued.
func (r *RemoteRangeReader) RangeRequests() int64 { return r.rangeRequests.Load() }

// OpenRemoteReaderAt prepares a random-access io.ReaderAt for remote Parquet files using
// HTTP HEAD + GET Range requests. For presigned HTTP(S) GET URLs that reject HEAD (403/405),
// probes with GET Range: bytes=0-0 before falling back to full GET buffering.
func OpenRemoteReaderAt(ctx context.Context, rawURI string) (*RemoteRangeReader, int64, string, error) {
	client := &http.Client{Timeout: 60 * time.Second}
	headReq, logicalName, err := buildRemoteRequest(ctx, http.MethodHead, rawURI)
	if err != nil {
		return nil, 0, "", err
	}
	lowURI := strings.ToLower(strings.TrimSpace(rawURI))
	isHTTPPresignedCandidate := strings.HasPrefix(lowURI, "http://") || strings.HasPrefix(lowURI, "https://")

	resp, err := client.Do(headReq)
	if err == nil {
		_ = resp.Body.Close()
		if resp.StatusCode >= 200 && resp.StatusCode < 300 && resp.ContentLength > 0 {
			return &RemoteRangeReader{
				ctx:    ctx,
				client: client,
				rawURI: rawURI,
				size:   resp.ContentLength,
				etag:   strings.TrimSpace(resp.Header.Get("ETag")),
			}, resp.ContentLength, logicalName, nil
		}
		// Presigned GET URLs (S3/GCS/Azure) commonly return 403/405 on HEAD; probe with GET Range instead of failing.
		if !isHTTPPresignedCandidate && (resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusNotFound) {
			return nil, 0, "", remoteHTTPError(rawURI, resp.StatusCode)
		}
		if resp.StatusCode == http.StatusNotFound {
			return nil, 0, "", remoteHTTPError(rawURI, resp.StatusCode)
		}
	}

	// Probe size via GET Range: bytes=0-0 so presigned GET Parquet URLs still benefit from HTTP 206 Range streaming.
	if rangeProbeReq, probeName, probeErr := buildRemoteRequest(ctx, http.MethodGet, rawURI); probeErr == nil {
		rangeProbeReq.Header.Set("Range", "bytes=0-0")
		if pResp, pErr := client.Do(rangeProbeReq); pErr == nil {
			if pResp.StatusCode == http.StatusPartialContent {
				totalSize := parseContentRangeTotal(pResp.Header.Get("Content-Range"))
				_, _ = io.Copy(io.Discard, pResp.Body)
				_ = pResp.Body.Close()
				if totalSize > 0 {
					return &RemoteRangeReader{
						ctx:    ctx,
						client: client,
						rawURI: rawURI,
						size:   totalSize,
						etag:   strings.TrimSpace(pResp.Header.Get("ETag")),
					}, totalSize, probeName, nil
				}
			} else if pResp.StatusCode == http.StatusOK {
				data, readErr := io.ReadAll(pResp.Body)
				_ = pResp.Body.Close()
				if readErr != nil {
					return nil, 0, "", fmt.Errorf("reading %s: %w", SanitizeURI(rawURI), readErr)
				}
				rr := &RemoteRangeReader{
					ctx:      ctx,
					client:   client,
					rawURI:   rawURI,
					size:     int64(len(data)),
					fallback: bytes.NewReader(data),
				}
				rr.bytesFetched.Store(int64(len(data)))
				return rr, int64(len(data)), probeName, nil
			} else {
				_ = pResp.Body.Close()
				if pResp.StatusCode == http.StatusForbidden || pResp.StatusCode == http.StatusUnauthorized || pResp.StatusCode == http.StatusNotFound {
					return nil, 0, "", remoteHTTPError(rawURI, pResp.StatusCode)
				}
			}
		}
	}

	// Final fallback for servers that reject HEAD and Range probes.
	rc, name, openErr := OpenRemote(ctx, rawURI)
	if openErr != nil {
		return nil, 0, "", openErr
	}
	defer rc.Close()
	data, readErr := io.ReadAll(rc)
	if readErr != nil {
		return nil, 0, "", fmt.Errorf("reading %s: %w", SanitizeURI(rawURI), readErr)
	}
	rr := &RemoteRangeReader{
		ctx:      ctx,
		client:   client,
		rawURI:   rawURI,
		size:     int64(len(data)),
		fallback: bytes.NewReader(data),
	}
	rr.bytesFetched.Store(int64(len(data)))
	return rr, int64(len(data)), name, nil
}

func parseContentRangeTotal(hdr string) int64 {
	slash := strings.LastIndex(hdr, "/")
	if slash < 0 || slash+1 >= len(hdr) {
		return 0
	}
	totalStr := strings.TrimSpace(hdr[slash+1:])
	if totalStr == "*" {
		return 0
	}
	n, err := strconv.ParseInt(totalStr, 10, 64)
	if err != nil || n <= 0 {
		return 0
	}
	return n
}

// ReadAt satisfies io.ReaderAt using bounded HTTP Range fetches with a 64KB chunk cache.
func (r *RemoteRangeReader) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, fmt.Errorf("negative offset %d", off)
	}
	if off >= r.size {
		return 0, io.EOF
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	if r.fallback != nil {
		return r.fallback.ReadAt(p, off)
	}

	want := int64(len(p))
	eofAfter := false
	if off+want > r.size {
		want = r.size - off
		eofAfter = true
	}

	// Serve directly from cached chunk when covered.
	cacheEnd := r.cacheStart + int64(len(r.cacheData))
	if len(r.cacheData) > 0 && off >= r.cacheStart && off+want <= cacheEnd {
		n := copy(p[:want], r.cacheData[off-r.cacheStart:off-r.cacheStart+want])
		if eofAfter {
			return n, io.EOF
		}
		return n, nil
	}

	// Compute a smart range window: at least 64KB, and for tail footer reads fetch the trailing 64KB
	// so Parquet magic + footer metadata complete in a single round-trip.
	fetchStart := off
	fetchLen := want
	if fetchLen < rangeChunkSize {
		fetchLen = rangeChunkSize
	}
	if r.size-off <= rangeChunkSize && r.size > rangeChunkSize {
		fetchStart = r.size - rangeChunkSize
		if fetchStart > off {
			fetchStart = off
		}
	}
	fetchEnd := fetchStart + fetchLen - 1
	if fetchEnd >= r.size {
		fetchEnd = r.size - 1
	}

	req, _, err := buildRemoteRequest(r.ctx, http.MethodGet, r.rawURI)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Range", fmt.Sprintf("bytes=%d-%d", fetchStart, fetchEnd))
	if r.etag != "" {
		req.Header.Set("If-Match", r.etag)
	}

	resp, err := r.client.Do(req)
	if err != nil {
		return 0, fmt.Errorf("range fetch %s [%d-%d]: %w", SanitizeURI(r.rawURI), fetchStart, fetchEnd, sanitizeNetErr(err))
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusPreconditionFailed {
		return 0, fmt.Errorf("remote object %s changed during scan (HTTP 412 ETag mismatch)", SanitizeURI(r.rawURI))
	}

	if respETag := strings.TrimSpace(resp.Header.Get("ETag")); r.etag != "" && respETag != "" && respETag != r.etag {
		return 0, fmt.Errorf("remote object %s changed during scan (ETag %s != %s)", SanitizeURI(r.rawURI), respETag, r.etag)
	}

	body, readErr := io.ReadAll(resp.Body)
	if readErr != nil {
		return 0, fmt.Errorf("reading range body %s: %w", SanitizeURI(r.rawURI), readErr)
	}
	r.bytesFetched.Add(int64(len(body)))

	switch resp.StatusCode {
	case http.StatusPartialContent:
		r.rangeRequests.Add(1)
		r.cacheStart = fetchStart
		r.cacheData = body
		rel := off - fetchStart
		if rel < 0 || rel >= int64(len(body)) {
			return 0, io.ErrUnexpectedEOF
		}
		n := copy(p[:want], body[rel:])
		if eofAfter || int64(n) < int64(len(p)) {
			return n, io.EOF
		}
		return n, nil
	case http.StatusOK:
		// Server ignored Range header and sent the full object; cache it once to avoid repeat downloads.
		r.fallback = bytes.NewReader(body)
		return r.fallback.ReadAt(p, off)
	default:
		return 0, remoteHTTPError(r.rawURI, resp.StatusCode)
	}
}

func buildRemoteRequest(ctx context.Context, method string, rawURI string) (*http.Request, string, error) {
	u, err := url.Parse(strings.TrimSpace(rawURI))
	if err != nil {
		return nil, "", fmt.Errorf("invalid remote URI %q", SanitizeURI(rawURI))
	}

	switch strings.ToLower(u.Scheme) {
	case "s3":
		return buildS3Request(ctx, method, u)
	case "gs":
		return buildGCSRequest(ctx, method, u)
	case "az":
		return buildAzureRequest(ctx, method, u)
	case "http", "https":
		req, err := http.NewRequestWithContext(ctx, method, rawURI, nil)
		if err != nil {
			return nil, "", sanitizeNetErr(err)
		}
		req.Header.Set("User-Agent", "piism/0.10.0")
		return req, u.Path, nil
	default:
		return nil, "", fmt.Errorf("unsupported remote scheme %q", u.Scheme)
	}
}

func remoteHTTPError(rawURI string, code int) error {
	safe := SanitizeURI(rawURI)
	low := strings.ToLower(safe)
	switch {
	case strings.HasPrefix(low, "s3://"):
		return fmt.Errorf("S3 HTTP %d for %s (check AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY / AWS_REGION)", code, safe)
	case strings.HasPrefix(low, "gs://"):
		return fmt.Errorf("GCS HTTP %d for %s (set GOOGLE_OAUTH_ACCESS_TOKEN for private buckets)", code, safe)
	case strings.HasPrefix(low, "az://"):
		return fmt.Errorf("Azure Blob HTTP %d for %s (set AZURE_STORAGE_SAS_TOKEN for private containers)", code, safe)
	default:
		return fmt.Errorf("HTTP %d fetching %s", code, safe)
	}
}

func buildS3Request(ctx context.Context, method string, u *url.URL) (*http.Request, string, error) {
	bucket := u.Host
	key := strings.TrimPrefix(u.Path, "/")
	if bucket == "" || key == "" {
		return nil, "", fmt.Errorf("invalid S3 URI %q (expected s3://bucket/path/to/file)", SanitizeURI(u.String()))
	}

	region := os.Getenv("AWS_REGION")
	if region == "" {
		region = os.Getenv("AWS_DEFAULT_REGION")
	}
	if region == "" {
		region = "us-east-1"
	}

	endpoint := strings.TrimRight(os.Getenv("AWS_ENDPOINT_URL"), "/")
	var targetURL string
	if endpoint != "" {
		targetURL = fmt.Sprintf("%s/%s/%s", endpoint, bucket, escapeS3Path(key))
	} else {
		targetURL = fmt.Sprintf("https://%s.s3.%s.amazonaws.com/%s", bucket, region, escapeS3Path(key))
	}

	req, err := http.NewRequestWithContext(ctx, method, targetURL, nil)
	if err != nil {
		return nil, "", sanitizeNetErr(err)
	}
	req.Header.Set("User-Agent", "piism/0.10.0")

	accessKey := os.Getenv("AWS_ACCESS_KEY_ID")
	secretKey := os.Getenv("AWS_SECRET_ACCESS_KEY")
	sessionToken := os.Getenv("AWS_SESSION_TOKEN")
	if accessKey != "" && secretKey != "" {
		SignAWSSigV4(req, accessKey, secretKey, sessionToken, region, "s3", time.Now().UTC())
	}
	return req, key, nil
}

// SignAWSSigV4 signs an HTTP request with an empty body using AWS Signature Version 4 (pure Go stdlib).
func SignAWSSigV4(req *http.Request, accessKey, secretKey, sessionToken, region, service string, now time.Time) {
	SignAWSSigV4WithPayloadHash(req, sha256Hex(""), accessKey, secretKey, sessionToken, region, service, now)
}

// SignAWSSigV4WithPayloadHash signs an HTTP request with a caller-provided SHA-256 hex payload hash.
func SignAWSSigV4WithPayloadHash(req *http.Request, payloadHash, accessKey, secretKey, sessionToken, region, service string, now time.Time) {
	amzDate := now.UTC().Format("20060102T150405Z")
	dateStamp := now.UTC().Format("20060102")

	req.Header.Set("Host", req.URL.Host)
	req.Header.Set("X-Amz-Date", amzDate)
	req.Header.Set("X-Amz-Content-Sha256", payloadHash)
	if sessionToken != "" {
		req.Header.Set("X-Amz-Security-Token", sessionToken)
	}

	signedHeaderKeys := []string{"host", "x-amz-content-sha256", "x-amz-date"}
	if sessionToken != "" {
		signedHeaderKeys = append(signedHeaderKeys, "x-amz-security-token")
	}
	sort.Strings(signedHeaderKeys)

	var canonHeaders strings.Builder
	for _, k := range signedHeaderKeys {
		val := req.URL.Host
		if k != "host" {
			val = strings.TrimSpace(req.Header.Get(k))
		}
		canonHeaders.WriteString(k)
		canonHeaders.WriteString(":")
		canonHeaders.WriteString(val)
		canonHeaders.WriteString("\n")
	}
	signedHeaders := strings.Join(signedHeaderKeys, ";")

	canonPath := req.URL.Path
	if canonPath == "" {
		canonPath = "/"
	}
	canonPath = awsURIEncode(canonPath, false)
	canonQuery := canonicalAWSQuery(req.URL.Query())

	canonicalRequest := strings.Join([]string{
		req.Method,
		canonPath,
		canonQuery,
		canonHeaders.String(),
		signedHeaders,
		payloadHash,
	}, "\n")

	credentialScope := fmt.Sprintf("%s/%s/%s/aws4_request", dateStamp, region, service)
	stringToSign := strings.Join([]string{
		"AWS4-HMAC-SHA256",
		amzDate,
		credentialScope,
		sha256Hex(canonicalRequest),
	}, "\n")

	kDate := hmacSHA256([]byte("AWS4"+secretKey), dateStamp)
	kRegion := hmacSHA256(kDate, region)
	kService := hmacSHA256(kRegion, service)
	kSigning := hmacSHA256(kService, "aws4_request")
	signature := hex.EncodeToString(hmacSHA256(kSigning, stringToSign))

	authHeader := fmt.Sprintf("AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		accessKey, credentialScope, signedHeaders, signature)
	req.Header.Set("Authorization", authHeader)
}

// awsURIEncode implements strict AWS SigV4 RFC 3986 percent-encoding, escaping '=' (%3D),
// ':', '+', and all non-unreserved bytes so Hive/Spark partition paths like dt=2026-01-01/ sign cleanly.
func awsURIEncode(s string, encodeSlash bool) string {
	const hexDigits = "0123456789ABCDEF"
	var b strings.Builder
	b.Grow(len(s) + 16)
	for i := 0; i < len(s); i++ {
		c := s[i]
		isUnreserved := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
			c == '-' || c == '_' || c == '.' || c == '~'
		if isUnreserved || (!encodeSlash && c == '/') {
			b.WriteByte(c)
		} else {
			b.WriteByte('%')
			b.WriteByte(hexDigits[c>>4])
			b.WriteByte(hexDigits[c&0x0F])
		}
	}
	return b.String()
}

func canonicalAWSQuery(q url.Values) string {
	if len(q) == 0 {
		return ""
	}
	keys := make([]string, 0, len(q))
	for k := range q {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var parts []string
	for _, k := range keys {
		ek := awsURIEncode(k, true)
		vals := append([]string(nil), q[k]...)
		sort.Strings(vals)
		for _, v := range vals {
			parts = append(parts, ek+"="+awsURIEncode(v, true))
		}
	}
	return strings.Join(parts, "&")
}

func escapeS3Path(key string) string {
	return awsURIEncode(key, false)
}

func sha256Hex(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

func hmacSHA256(key []byte, data string) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(data))
	return mac.Sum(nil)
}

func buildGCSRequest(ctx context.Context, method string, u *url.URL) (*http.Request, string, error) {
	bucket := u.Host
	obj := strings.TrimPrefix(u.Path, "/")
	if bucket == "" || obj == "" {
		return nil, "", fmt.Errorf("invalid GCS URI %q (expected gs://bucket/path/to/object)", SanitizeURI(u.String()))
	}

	base := strings.TrimRight(os.Getenv("GCS_ENDPOINT_URL"), "/")
	if base == "" {
		base = "https://storage.googleapis.com"
	}
	targetURL := fmt.Sprintf("%s/storage/v1/b/%s/o/%s?alt=media", base, url.PathEscape(bucket), url.PathEscape(obj))

	req, err := http.NewRequestWithContext(ctx, method, targetURL, nil)
	if err != nil {
		return nil, "", sanitizeNetErr(err)
	}
	req.Header.Set("User-Agent", "piism/0.10.0")
	if tok := strings.TrimSpace(os.Getenv("GOOGLE_OAUTH_ACCESS_TOKEN")); tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	return req, obj, nil
}

func buildAzureRequest(ctx context.Context, method string, u *url.URL) (*http.Request, string, error) {
	account := u.Host
	trimmedPath := strings.TrimPrefix(u.Path, "/")
	slash := strings.Index(trimmedPath, "/")
	if account == "" || slash <= 0 || slash == len(trimmedPath)-1 {
		return nil, "", fmt.Errorf("invalid Azure URI %q (expected az://account/container/blob)", SanitizeURI(u.String()))
	}
	container := trimmedPath[:slash]
	blob := trimmedPath[slash+1:]

	base := strings.TrimRight(os.Getenv("AZURE_BLOB_ENDPOINT_URL"), "/")
	if base == "" {
		base = fmt.Sprintf("https://%s.blob.core.windows.net", account)
	}
	targetURL := fmt.Sprintf("%s/%s/%s", base, url.PathEscape(container), escapeS3Path(blob))
	if sas := strings.TrimPrefix(strings.TrimSpace(os.Getenv("AZURE_STORAGE_SAS_TOKEN")), "?"); sas != "" {
		targetURL += "?" + sas
	}

	req, err := http.NewRequestWithContext(ctx, method, targetURL, nil)
	if err != nil {
		return nil, "", sanitizeNetErr(err)
	}
	req.Header.Set("User-Agent", "piism/0.10.0")
	return req, blob, nil
}
