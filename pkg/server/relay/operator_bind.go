package iscprelayreference

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Infinimesh-ai/ISCP/pkg/iscp/canonical"
	"github.com/Infinimesh-ai/ISCP/pkg/iscp/crypto"
	"github.com/Infinimesh-ai/ISCP/pkg/iscp/duplex"
	"github.com/Infinimesh-ai/ISCP/pkg/iscp/identity"
	"github.com/Infinimesh-ai/ISCP/pkg/server/authority"
	"github.com/Infinimesh-ai/ISCP/pkg/server/httpx"
	"github.com/Infinimesh-ai/ISCP/pkg/server/postgres"
	"github.com/Infinimesh-ai/ISCP/pkg/server/repository"
)

// errOperatorBindConflict reports a bind-self that names a device another
// authority already owns, or a revoked device.
var errOperatorBindConflict = errors.New("operator bind conflicts with the device's registration")

// duplexAuthorityActive reports whether this Relay runs the explicit duplex
// authority (credential generations). Legacy bind-self tokens without a
// generation can never authenticate a duplex connection there.
func (s *Server) duplexAuthorityActive(ctx context.Context) (bool, error) {
	if s.cfg.DB == nil {
		return false, nil
	}
	var active bool
	err := s.cfg.DB.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM iscp_relay.writer_scopes WHERE scope_id=$1)`, s.cfg.RelayID).Scan(&active)
	return active, err
}

// bindDuplexIdentity is bind-self under the duplex authority: it registers
// the device in the authority tables (once), rotates its credential
// generation and issues versioned access and refresh credentials, all in one
// transaction. Devices bound this way have no node ownership and refresh
// through the standard duplex refresh path.
func (s *Server) bindDuplexIdentity(w http.ResponseWriter, r *http.Request, id identity.DeviceIdentity) {
	access, refresh, err := s.operatorBindDuplex(r.Context(), id)
	if errors.Is(err, errOperatorBindConflict) {
		httpx.WriteError(w, http.StatusConflict, err)
		return
	}
	if err != nil {
		httpx.WriteError(w, http.StatusServiceUnavailable, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"access": access, "refresh": refresh})
}

func (s *Server) operatorBindDuplex(parent context.Context, id identity.DeviceIdentity) (credential, credential, error) {
	var none credential
	if id.DomainID != s.cfg.DomainID {
		return none, none, errOperatorBindConflict
	}
	ctx, cancel := context.WithTimeout(parent, 5*time.Second)
	defer cancel()
	tx, err := s.cfg.DB.Begin(ctx)
	if err != nil {
		return none, none, err
	}
	defer tx.Rollback(context.Background())
	thumb, err := identity.Thumbprint(id)
	if err != nil {
		return none, none, errOperatorBindConflict
	}
	// A device owned by a node authority keeps its own lifecycle.
	var owned bool
	if err = tx.QueryRow(ctx, `SELECT to_regclass('iscp_relay.node_device_ownership') IS NOT NULL`).Scan(&owned); err != nil {
		return none, none, err
	}
	if owned {
		var exists bool
		if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM iscp_relay.node_device_ownership WHERE domain_id=$1 AND device_id=$2)`, id.DomainID, id.DeviceID).Scan(&exists); err != nil {
			return none, none, err
		}
		if exists {
			return none, none, errOperatorBindConflict
		}
	}
	req := authority.Request{ScopeID: s.cfg.RelayID, DomainID: s.cfg.DomainID, ExpectedWriterEpoch: s.writerEpoch}
	if err = authority.RegisterDevice(ctx, tx, req, id.DeviceID, "1"); err != nil {
		return none, none, err
	}
	var status, existingThumb string
	err = tx.QueryRow(ctx, `SELECT status,public_key_thumbprint FROM iscp_relay.devices WHERE domain_id=$1 AND device_id=$2 FOR UPDATE`, id.DomainID, id.DeviceID).Scan(&status, &existingThumb)
	switch {
	case err == pgx.ErrNoRows:
		raw, e := json.Marshal(id)
		if e != nil {
			return none, none, e
		}
		canon, e := canonical.Marshal(raw)
		if e != nil {
			return none, none, e
		}
		now := time.Now().UTC()
		uid, e := postgres.NewUUIDv7Like(now)
		if e != nil {
			return none, none, e
		}
		if e = repository.NewRelayRepository(tx).InsertDevice(ctx, repository.RelayDevice{ID: postgres.UUIDString(uid), DomainID: repository.DomainID(id.DomainID), DeviceID: id.DeviceID, IdentityRaw: raw, IdentityCanonical: canon, PublicKeyThumbprint: thumb, Status: "active", CreatedAt: now, UpdatedAt: now}); e != nil {
			return none, none, e
		}
	case err != nil:
		return none, none, err
	case status != "active" || existingThumb != thumb:
		return none, none, errOperatorBindConflict
	}
	snap, err := authority.Lock(ctx, tx, authority.Request{ScopeID: s.cfg.RelayID, DomainID: s.cfg.DomainID, ExpectedWriterEpoch: s.writerEpoch, Devices: []authority.DeviceLock{{ID: id.DeviceID, Exclusive: true}}, Owners: []authority.DeviceLock{{ID: id.DeviceID, Exclusive: true}}})
	if err != nil {
		return none, none, err
	}
	current := snap.Devices[id.DeviceID].CredentialGeneration
	next, err := duplex.Next(current)
	if err != nil {
		return none, none, err
	}
	now := time.Now().UTC()
	access := credential{DomainID: s.cfg.DomainID, DeviceID: id.DeviceID, Token: randomToken(), ExpiresAt: now.Add(15 * time.Minute)}
	access.Hash = crypto.SHA256([]byte(access.Token))
	refresh := credential{DomainID: s.cfg.DomainID, DeviceID: id.DeviceID, Token: randomToken(), ExpiresAt: now.Add(24 * time.Hour)}
	refresh.Hash = crypto.SHA256([]byte(refresh.Token))
	if err = repository.NewRelayRepository(tx).RevokeDeviceCredentials(ctx, repository.DomainID(s.cfg.DomainID), id.DeviceID, now); err != nil {
		return none, none, err
	}
	for _, value := range []struct {
		table, column string
		credential    credential
	}{{"access_tokens", "token_hash", access}, {"refresh_tokens", "refresh_hash", refresh}} {
		uid, e := postgres.NewUUIDv7Like(now)
		if e != nil {
			return none, none, e
		}
		if _, e = tx.Exec(ctx, "INSERT INTO iscp_relay."+value.table+"(id,domain_id,device_id,"+value.column+",issued_at,expires_at,credential_generation) VALUES($1,$2,$3,$4,$5,$6,$7)", postgres.UUIDString(uid), s.cfg.DomainID, id.DeviceID, value.credential.Hash, now, value.credential.ExpiresAt, next); e != nil {
			return none, none, e
		}
	}
	tag, err := tx.Exec(ctx, `UPDATE iscp_relay.device_authority SET credential_generation=$4,state_version=state_version+1 WHERE scope_id=$1 AND domain_id=$2 AND device_id=$3 AND credential_generation=$5 AND state='active'`, s.cfg.RelayID, s.cfg.DomainID, id.DeviceID, next, current)
	if err != nil {
		return none, none, err
	}
	if tag.RowsAffected() != 1 {
		return none, none, errOperatorBindConflict
	}
	if err = tx.Commit(ctx); err != nil {
		return none, none, err
	}
	s.mu.Lock()
	s.devices[id.DeviceID] = id
	s.mu.Unlock()
	return access, refresh, nil
}

// nodeOwnedDevice reports whether a node authority owns the device (approved
// service peers claimed during bind-self). Those keep their original
// bootstrap behavior.
func (s *Server) nodeOwnedDevice(ctx context.Context, id identity.DeviceIdentity) bool {
	if s.cfg.DB == nil {
		return false
	}
	var owned bool
	err := s.cfg.DB.QueryRow(ctx, `SELECT to_regclass('iscp_relay.node_device_ownership') IS NOT NULL AND EXISTS(SELECT 1 FROM iscp_relay.node_device_ownership WHERE domain_id=$1 AND device_id=$2)`, id.DomainID, id.DeviceID).Scan(&owned)
	return err == nil && owned
}

// operatorBoundRefresh reports whether a refresh token belongs to a device
// with no node ownership (bound by the operator), so the standard duplex
// refresh applies even when a managed adapter is configured.
func (s *Server) operatorBoundRefresh(ctx context.Context, token string) bool {
	if s.cfg.DB == nil || len(token) < 32 || len(token) > 512 {
		return false
	}
	var unowned bool
	err := s.cfg.DB.QueryRow(ctx, `SELECT EXISTS(
SELECT 1 FROM iscp_relay.refresh_tokens t
WHERE t.domain_id=$1 AND t.refresh_hash=$2
AND NOT EXISTS(SELECT 1 FROM iscp_relay.node_device_ownership o WHERE o.domain_id=t.domain_id AND o.device_id=t.device_id))`, s.cfg.DomainID, crypto.SHA256([]byte(token))).Scan(&unowned)
	return err == nil && unowned
}
