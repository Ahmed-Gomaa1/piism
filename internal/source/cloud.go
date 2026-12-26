package source

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"time"
)

// IsRemoteURI returns true if target points to a cloud object or HTTP(S) URL.
func IsRemoteURI(target string) bool {
	low := strings.ToLower(strings.TrimSpace(target))
	return strings.HasPrefix(low, "s3://") ||
		strings.HasPrefix(low, "gs://") ||
		strings.HasPrefix(low, "az://") ||
		strings.HasPrefix(low, "http://") ||
		strings.HasPrefix(low, "https://")
}

// OpenRemote streams an object from S3 (SigV4), Google Cloud Storage (gs://),
// Azure Blob Storage (az://), or direct HTTP(S) presigned URLs without heavy cloud SDKs.
// Returns the open body stream and the logical filename (used for format auto-detection).
func OpenRemote(ctx context.Context, rawURI string) (io.ReadCloser, string, error) {
	u, err := url.Parse(strings.TrimSpace(rawURI))
	if err != nil {
		return nil, "", fmt.Errorf("invalid remote URI %q: %w", rawURI, err)
	}

	client := &http.Client{Timeout: 60 * time.Second}
	switch strings.ToLower(u.Scheme) {
	case "s3":
		return openS3(ctx, client, u)
	case "gs":
		return openGCS(ctx, client, u)
	case "az":
		return openAzureBlob(ctx, client, u)
	case "http", "https":
		return openHTTP(ctx, client, rawURI, u.Path)
	default:
		return nil, "", fmt.Errorf("unsupported remote scheme %q", u.Scheme)
	}
}

func openHTTP(ctx context.Context, client *http.Client, rawURL string, logicalPath string) (io.ReadCloser, string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, "", err
	}
	req.Header.Set("User-Agent", "piism/0.5.0")
	resp, err := client.Do(req)
	if err != nil {
		return nil, "", fmt.Errorf("fetching %s: %w", rawURL, err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		_ = resp.Body.Close()
		return nil, "", fmt.Errorf("HTTP %d fetching %s", resp.StatusCode, rawURL)
	}
	return resp.Body, logicalPath, nil
}

// openS3 streams s3://bucket/key using pure-Go AWS Signature Version 4 (works with AWS S3, Cloudflare R2, MinIO).
func openS3(ctx context.Context, client *http.Client, u *url.URL) (io.ReadCloser, string, error) {
	bucket := u.Host
	key := strings.TrimPrefix(u.Path, "/")
	if bucket == "" || key == "" {
		return nil, "", fmt.Errorf("invalid S3 URI %q (expected s3://bucket/path/to/file)", u.String())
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

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return nil, "", err
	}

	accessKey := os.Getenv("AWS_ACCESS_KEY_ID")
	secretKey := os.Getenv("AWS_SECRET_ACCESS_KEY")
	sessionToken := os.Getenv("AWS_SESSION_TOKEN")
	if accessKey != "" && secretKey != "" {
		SignAWSSigV4(req, accessKey, secretKey, sessionToken, region, "s3", time.Now().UTC())
	}

	resp, err := client.Do(req)
	if err != nil {
		return nil, "", fmt.Errorf("fetching %s: %w", u.String(), err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		_ = resp.Body.Close()
		return nil, "", fmt.Errorf("S3 HTTP %d for %s (check AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY / AWS_REGION)", resp.StatusCode, u.String())
	}
	return resp.Body, key, nil
}

// SignAWSSigV4 signs an HTTP GET request with AWS Signature Version 4 (pure Go stdlib).
func SignAWSSigV4(req *http.Request, accessKey, secretKey, sessionToken, region, service string, now time.Time) {
	amzDate := now.UTC().Format("20060102T150405Z")
	dateStamp := now.UTC().Format("20060102")
	emptyHash := sha256Hex("")

	req.Header.Set("Host", req.URL.Host)
	req.Header.Set("X-Amz-Date", amzDate)
	req.Header.Set("X-Amz-Content-Sha256", emptyHash)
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

	canonPath := req.URL.EscapedPath()
	if canonPath == "" {
		canonPath = "/"
	}
	canonQuery := req.URL.Query().Encode()

	canonicalRequest := strings.Join([]string{
		req.Method,
		canonPath,
		canonQuery,
		canonHeaders.String(),
		signedHeaders,
		emptyHash,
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

func escapeS3Path(key string) string {
	parts := strings.Split(key, "/")
	for i, p := range parts {
		parts[i] = url.PathEscape(p)
	}
	return strings.Join(parts, "/")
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

// openGCS streams gs://bucket/object via Google Cloud Storage JSON API (supports GOOGLE_OAUTH_ACCESS_TOKEN).
func openGCS(ctx context.Context, client *http.Client, u *url.URL) (io.ReadCloser, string, error) {
	bucket := u.Host
	obj := strings.TrimPrefix(u.Path, "/")
	if bucket == "" || obj == "" {
		return nil, "", fmt.Errorf("invalid GCS URI %q (expected gs://bucket/path/to/object)", u.String())
	}

	base := strings.TrimRight(os.Getenv("GCS_ENDPOINT_URL"), "/")
	if base == "" {
		base = "https://storage.googleapis.com"
	}
	targetURL := fmt.Sprintf("%s/storage/v1/b/%s/o/%s?alt=media", base, url.PathEscape(bucket), url.PathEscape(obj))

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return nil, "", err
	}
	if tok := strings.TrimSpace(os.Getenv("GOOGLE_OAUTH_ACCESS_TOKEN")); tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}

	resp, err := client.Do(req)
	if err != nil {
		return nil, "", fmt.Errorf("fetching %s: %w", u.String(), err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		_ = resp.Body.Close()
		return nil, "", fmt.Errorf("GCS HTTP %d for %s (set GOOGLE_OAUTH_ACCESS_TOKEN for private buckets)", resp.StatusCode, u.String())
	}
	return resp.Body, obj, nil
}

// openAzureBlob streams az://account/container/blob via Azure Blob REST API (supports AZURE_STORAGE_SAS_TOKEN).
func openAzureBlob(ctx context.Context, client *http.Client, u *url.URL) (io.ReadCloser, string, error) {
	account := u.Host
	trimmedPath := strings.TrimPrefix(u.Path, "/")
	slash := strings.Index(trimmedPath, "/")
	if account == "" || slash <= 0 || slash == len(trimmedPath)-1 {
		return nil, "", fmt.Errorf("invalid Azure URI %q (expected az://account/container/blob)", u.String())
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

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return nil, "", err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, "", fmt.Errorf("fetching %s: %w", u.String(), err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		_ = resp.Body.Close()
		return nil, "", fmt.Errorf("Azure Blob HTTP %d for %s (set AZURE_STORAGE_SAS_TOKEN for private containers)", resp.StatusCode, u.String())
	}
	return resp.Body, blob, nil
}
