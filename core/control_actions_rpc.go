package core

import (
	"context"
	"encoding/json"
	"errors"
)

type controlReq struct {
	Op      string          `json:"op"` // "audit_read", "destroy"
	Cursor  int             `json:"cursor,omitempty"`
	Limit   int             `json:"limit,omitempty"`
	Destroy *DestroyMessage `json:"destroy,omitempty"`
}

type controlResp struct {
	OK      bool         `json:"ok"`
	Error   string       `json:"error,omitempty"`
	Entries []AuditEntry `json:"entries,omitempty"`
	Next    int          `json:"next,omitempty"`
}

type actionReq struct {
	ActionID string            `json:"action_id"`
	Params   map[string]string `json:"params,omitempty"`
}

type actionResp struct {
	OK     bool          `json:"ok"`
	Error  string        `json:"error,omitempty"`
	Result *ActionResult `json:"result,omitempty"`
}

// HandleActionStream serves StreamActions (0x04) using ActionRunner.
func HandleActionStream(ctx context.Context, conn Conn, s Stream, ar *ActionRunner) {
	defer s.Close()
	rb, err := ReadFrame(s, MaxControlFrameBytes)
	if err != nil {
		s.Reset(1)
		return
	}
	var req actionReq
	if err := json.Unmarshal(rb, &req); err != nil {
		b, _ := json.Marshal(actionResp{OK: false, Error: "bad request"})
		_ = WriteFrame(s, b, MaxControlFrameBytes)
		return
	}
	res, err := ar.Run(ctx, conn.PeerDeviceID(), req.ActionID, req.Params)
	if err != nil {
		b, _ := json.Marshal(actionResp{OK: false, Error: err.Error(), Result: res})
		_ = WriteFrame(s, b, MaxControlFrameBytes)
		return
	}
	b, _ := json.Marshal(actionResp{OK: true, Result: res})
	_ = WriteFrame(s, b, MaxControlFrameBytes)
}

// RemoteRunAction invokes a pre-approved action on a connected peer over StreamActions (0x04).
func RemoteRunAction(ctx context.Context, conn Conn, actionID string, params map[string]string) (*ActionResult, error) {
	s, err := conn.OpenStreamSync(ctx)
	if err != nil {
		return nil, err
	}
	defer s.Close()
	if err := WriteStreamHeader(s, StreamActions); err != nil {
		s.Reset(1)
		return nil, err
	}
	reqBytes, _ := json.Marshal(actionReq{ActionID: actionID, Params: params})
	if err := WriteFrame(s, reqBytes, MaxControlFrameBytes); err != nil {
		return nil, err
	}
	rb, err := ReadFrame(s, MaxControlFrameBytes)
	if err != nil {
		return nil, err
	}
	var resp actionResp
	if err := json.Unmarshal(rb, &resp); err != nil {
		return nil, err
	}
	if !resp.OK {
		return resp.Result, errors.New(resp.Error)
	}
	return resp.Result, nil
}

// HandleControlStream serves StreamControl (0x01) for audit_read and destroy.
func HandleControlStream(conn Conn, s Stream, m *Manifest, selfID string, al *AuditLogger, onDestroy func(DestroyMessage) error) {
	defer s.Close()
	rb, err := ReadFrame(s, MaxControlFrameBytes)
	if err != nil {
		s.Reset(1)
		return
	}
	var req controlReq
	if err := json.Unmarshal(rb, &req); err != nil {
		b, _ := json.Marshal(controlResp{OK: false, Error: "bad request"})
		_ = WriteFrame(s, b, MaxControlFrameBytes)
		return
	}
	switch req.Op {
	case "audit_read":
		if !Authorize(m, conn.PeerDeviceID(), selfID, CapAuditRead, "") {
			if al != nil {
				_ = al.Log(conn.PeerDeviceID(), CapAuditRead, "audit", "denied")
			}
			b, _ := json.Marshal(controlResp{OK: false, Error: genericDeniedErr})
			_ = WriteFrame(s, b, MaxControlFrameBytes)
			return
		}
		entries, next, err := al.ReadPaged(req.Cursor, req.Limit)
		if err != nil {
			b, _ := json.Marshal(controlResp{OK: false, Error: "read failed"})
			_ = WriteFrame(s, b, MaxControlFrameBytes)
			return
		}
		b, _ := json.Marshal(controlResp{OK: true, Entries: entries, Next: next})
		_ = WriteFrame(s, b, MaxControlFrameBytes)

	case "destroy":
		if req.Destroy == nil || onDestroy == nil {
			b, _ := json.Marshal(controlResp{OK: false, Error: "invalid destroy"})
			_ = WriteFrame(s, b, MaxControlFrameBytes)
			return
		}
		if err := onDestroy(*req.Destroy); err != nil {
			b, _ := json.Marshal(controlResp{OK: false, Error: genericDeniedErr})
			_ = WriteFrame(s, b, MaxControlFrameBytes)
			return
		}
		b, _ := json.Marshal(controlResp{OK: true})
		_ = WriteFrame(s, b, MaxControlFrameBytes)
	}
}

// RemoteAuditRead fetches paged audit log entries from an admin-authorized peer.
func RemoteAuditRead(ctx context.Context, conn Conn, cursor, limit int) ([]AuditEntry, int, error) {
	s, err := conn.OpenStreamSync(ctx)
	if err != nil {
		return nil, 0, err
	}
	defer s.Close()
	if err := WriteStreamHeader(s, StreamControl); err != nil {
		s.Reset(1)
		return nil, 0, err
	}
	reqBytes, _ := json.Marshal(controlReq{Op: "audit_read", Cursor: cursor, Limit: limit})
	if err := WriteFrame(s, reqBytes, MaxControlFrameBytes); err != nil {
		return nil, 0, err
	}
	rb, err := ReadFrame(s, MaxControlFrameBytes)
	if err != nil {
		return nil, 0, err
	}
	var resp controlResp
	if err := json.Unmarshal(rb, &resp); err != nil {
		return nil, 0, err
	}
	if !resp.OK {
		return nil, 0, errors.New(resp.Error)
	}
	return resp.Entries, resp.Next, nil
}
