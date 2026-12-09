package core

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// HubTLSConfig builds a TLS 1.3 client config pinned to hubPin (S3, S17).
func HubTLSConfig(hubPin string) *tls.Config {
	return &tls.Config{
		MinVersion:         tls.VersionTLS13,
		InsecureSkipVerify: true, // Replaced by VerifyPeerCertificate hub_pin check.
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) != 1 {
				return errors.New("expected one hub certificate")
			}
			cert, err := x509.ParseCertificate(rawCerts[0])
			if err != nil {
				return err
			}
			pub, alg, err := CanonicalPubKeyBytes(cert.PublicKey)
			if err != nil {
				return err
			}
			got := ComputeDeviceID(alg, pub)
			if subtle.ConstantTimeCompare([]byte(got), []byte(hubPin)) != 1 {
				return errors.New("hub_pin mismatch")
			}
			return nil
		},
	}
}

// BuildHubRequestSignInput builds the canonical Sec. 5.5 hub request signing input.
func BuildHubRequestSignInput(nonce16 []byte, method, pathAndQuery string, body []byte) []byte {
	bodySum := sha256.Sum256(body)
	var b bytes.Buffer
	b.WriteString("mesh-hub-req-v1")
	b.WriteByte(0x0A)
	b.Write(nonce16)
	b.WriteByte(0x0A)
	b.WriteString(method)
	b.WriteByte(0x0A)
	b.WriteString(pathAndQuery)
	b.WriteByte(0x0A)
	b.Write(bodySum[:])
	return b.Bytes()
}

// HubClient communicates with meshhub over pinned TLS 1.3 with challenge-nonce auth.
type HubClient struct {
	BaseURL string
	HTTP    *http.Client
}

// NewHubClient creates a HubClient pinned to hubPin.
func NewHubClient(baseURL, hubPin string) *HubClient {
	if !strings.HasPrefix(baseURL, "https://") {
		baseURL = "https://" + baseURL
	}
	baseURL = strings.TrimRight(baseURL, "/")
	return &HubClient{
		BaseURL: baseURL,
		HTTP: &http.Client{
			Timeout: 15 * time.Second,
			Transport: &http.Transport{
				TLSClientConfig: HubTLSConfig(hubPin),
			},
		},
	}
}

func (c *HubClient) fetchNonce() (string, []byte, error) {
	resp, err := c.HTTP.Post(c.BaseURL+"/v1/challenge", "application/json", nil)
	if err != nil {
		return "", nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", nil, fmt.Errorf("challenge failed: HTTP %d", resp.StatusCode)
	}
	var out struct {
		Nonce string `json:"nonce"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return "", nil, err
	}
	raw, err := hex.DecodeString(out.Nonce)
	if err != nil || len(raw) != 16 {
		return "", nil, errors.New("invalid hub nonce")
	}
	return out.Nonce, raw, nil
}

func (c *HubClient) doSigned(method, path string, body []byte, devID, alg string, signer crypto.Signer, out any) error {
	nonceHex, nonceRaw, err := c.fetchNonce()
	if err != nil {
		return err
	}
	var r io.Reader
	if body != nil {
		r = bytes.NewReader(body)
	}
	req, err := http.NewRequest(method, c.BaseURL+path, r)
	if err != nil {
		return err
	}
	msg := BuildHubRequestSignInput(nonceRaw, method, path, body)
	sig, err := SignApp(alg, signer, msg)
	if err != nil {
		return err
	}
	if devID != "" {
		req.Header.Set("X-Mesh-Device", devID)
	}
	req.Header.Set("X-Mesh-Nonce", nonceHex)
	req.Header.Set("X-Mesh-Sig", hex.EncodeToString(sig))
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	rb, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("hub %s %s: HTTP %d: %s", method, path, resp.StatusCode, strings.TrimSpace(string(rb)))
	}
	if out != nil {
		return json.Unmarshal(rb, out)
	}
	return nil
}

func (c *HubClient) doUnsigned(method, path string, body []byte, out any) error {
	var r io.Reader
	if body != nil {
		r = bytes.NewReader(body)
	}
	req, err := http.NewRequest(method, c.BaseURL+path, r)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	rb, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("hub %s %s: HTTP %d: %s", method, path, resp.StatusCode, strings.TrimSpace(string(rb)))
	}
	if out != nil {
		return json.Unmarshal(rb, out)
	}
	return nil
}

// CreateGroup uploads manifest v1 to meshhub.
func (c *HubClient) CreateGroup(sm *SignedManifest) error {
	b, _ := json.Marshal(sm)
	return c.doUnsigned(http.MethodPost, "/v1/groups", b, nil)
}

// PutManifest uploads an admin-signed manifest update.
func (c *HubClient) PutManifest(groupID string, sm *SignedManifest, adminDevID, admAlg string, admSigner crypto.Signer) error {
	b, _ := json.Marshal(sm)
	return c.doSigned(http.MethodPut, "/v1/groups/"+groupID+"/manifests", b, adminDevID, admAlg, admSigner, nil)
}

// GetManifests fetches the manifest chain starting at fromVer.
func (c *HubClient) GetManifests(groupID string, fromVer uint64, devID, alg string, signer crypto.Signer) ([]*SignedManifest, error) {
	var out struct {
		Manifests []*SignedManifest `json:"manifests"`
	}
	path := fmt.Sprintf("/v1/groups/%s/manifests?from=%d", groupID, fromVer)
	if err := c.doSigned(http.MethodGet, path, nil, devID, alg, signer, &out); err != nil {
		return nil, err
	}
	return out.Manifests, nil
}

// CreateInvite creates a 10-minute single-use invite token.
func (c *HubClient) CreateInvite(groupID, adminDevID, admAlg string, admSigner crypto.Signer) (string, error) {
	var out struct {
		Token string `json:"token"`
	}
	if err := c.doSigned(http.MethodPost, "/v1/groups/"+groupID+"/invites", nil, adminDevID, admAlg, admSigner, &out); err != nil {
		return "", err
	}
	return out.Token, nil
}

// SubmitJoinRequest submits a join request using an invite token.
func (c *HubClient) SubmitJoinRequest(groupID, tokenHex string, id *Identity, name, platform string) (string, string, error) {
	body, _ := json.Marshal(map[string]string{
		"token":            tokenHex,
		"new_identity_pub": hex.EncodeToString(id.PubBytes),
		"alg":              id.Alg,
		"name":             name,
		"platform":         platform,
	})
	var out struct {
		RequestID string `json:"request_id"`
		Code      string `json:"code"`
	}
	if err := c.doUnsigned(http.MethodPost, "/v1/groups/"+groupID+"/join-requests", body, &out); err != nil {
		return "", "", err
	}
	return out.RequestID, out.Code, nil
}

// JoinRequestInfo represents a pending join request listed by an admin.
type JoinRequestInfo struct {
	ID             string `json:"id"`
	NewIdentityPub string `json:"new_identity_pub"`
	Alg            string `json:"alg"`
	Name           string `json:"name"`
	Platform       string `json:"platform"`
	Code           string `json:"code"`
	Status         string `json:"status"`
}

// ListJoinRequests fetches join requests for groupID.
func (c *HubClient) ListJoinRequests(groupID, adminDevID, admAlg string, admSigner crypto.Signer) ([]JoinRequestInfo, error) {
	var out struct {
		JoinRequests []JoinRequestInfo `json:"join_requests"`
	}
	if err := c.doSigned(http.MethodGet, "/v1/groups/"+groupID+"/join-requests", nil, adminDevID, admAlg, admSigner, &out); err != nil {
		return nil, err
	}
	return out.JoinRequests, nil
}

// ApproveJoinRequest marks a join request approved on the hub.
func (c *HubClient) ApproveJoinRequest(groupID, reqID, adminDevID, admAlg string, admSigner crypto.Signer) error {
	return c.doSigned(http.MethodPost, "/v1/groups/"+groupID+"/join-requests/"+reqID+"/approve", nil, adminDevID, admAlg, admSigner, nil)
}

// PostEnrolOffer registers a headless enrolment offer.
func (c *HubClient) PostEnrolOffer(id *Identity, name, platform string) (string, error) {
	body, _ := json.Marshal(map[string]string{
		"identity_pub": hex.EncodeToString(id.PubBytes),
		"alg":          id.Alg,
		"name":         name,
		"platform":     platform,
	})
	var out struct {
		OfferID string `json:"offer_id"`
	}
	if err := c.doUnsigned(http.MethodPost, "/v1/enrol-offers", body, &out); err != nil {
		return "", err
	}
	return out.OfferID, nil
}

// PollEnrolOffer polls an enrolment offer signed by the offer's identity key.
func (c *HubClient) PollEnrolOffer(offerID string, id *Identity) (string, string, error) {
	var out struct {
		Status  string `json:"status"`
		GroupID string `json:"group_id"`
	}
	if err := c.doSigned(http.MethodGet, "/v1/enrol-offers/"+offerID, nil, "", id.Alg, id.Signer, &out); err != nil {
		return "", "", err
	}
	return out.Status, out.GroupID, nil
}

// ReportSeen updates the device's address hint on the hub.
func (c *HubClient) ReportSeen(groupID, addrHint string, id *Identity) error {
	body, _ := json.Marshal(map[string]string{"addr_hint": addrHint})
	return c.doSigned(http.MethodPost, "/v1/groups/"+groupID+"/devices/seen", body, id.DeviceID, id.Alg, id.Signer, nil)
}

// DeviceSeenInfo describes one device's last-seen status from the hub.
type DeviceSeenInfo struct {
	DeviceID string `json:"device_id"`
	LastSeen int64  `json:"last_seen"`
	AddrHint string `json:"addr_hint"`
}

// GetDevicesSeen returns all devices_seen rows for groupID.
func (c *HubClient) GetDevicesSeen(groupID string, id *Identity) ([]DeviceSeenInfo, error) {
	var out struct {
		Devices []DeviceSeenInfo `json:"devices"`
	}
	if err := c.doSigned(http.MethodGet, "/v1/groups/"+groupID+"/devices/seen", nil, id.DeviceID, id.Alg, id.Signer, &out); err != nil {
		return nil, err
	}
	return out.Devices, nil
}

// PostTombstone uploads a self-verifying Destroy message to the hub.
func (c *HubClient) PostTombstone(dm DestroyMessage) error {
	b, _ := json.Marshal(dm)
	return c.doUnsigned(http.MethodPost, "/v1/groups/"+dm.GroupID+"/tombstones", b, nil)
}

// GetTombstone checks whether a group has been destroyed.
func (c *HubClient) GetTombstone(groupID string) (bool, string, error) {
	var out struct {
		Exists         bool   `json:"exists"`
		DestroyMessage string `json:"destroy_message"`
	}
	if err := c.doUnsigned(http.MethodGet, "/v1/groups/"+groupID+"/tombstones", nil, &out); err != nil {
		return false, "", err
	}
	return out.Exists, out.DestroyMessage, nil
}
