// Copyright © 2020 Kaleido
// Modifications copyright © 2026 deltaDAO: rewritten. Keys are only generated (never
// imported or exported), digests must be exactly 32 bytes, nothing about keys is logged,
// and signing uses github.com/decred/dcrd/dcrec/secp256k1. See CHANGELOG.md.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package backend

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
	"github.com/openbao/openbao/sdk/v2/framework"
	"github.com/openbao/openbao/sdk/v2/logical"
	"golang.org/x/crypto/sha3"
)

const keysPrefix = "keys/"

var (
	addressPattern = regexp.MustCompile(`^0x[0-9a-f]{40}$`)
	digestPattern  = regexp.MustCompile(`^0x[0-9a-fA-F]{64}$`)

	errImportUnsupported = errors.New("keys are generated inside OpenBao; importing a key is not supported")
)

// key is the stored record (seal-wrapped where the seal supports it).
type key struct {
	Address string `json:"address"`
	// Hex of the 32-byte scalar, without 0x.
	PrivateKey string `json:"private_key"`
	// Hex of the uncompressed public key without the 0x04 prefix (X || Y).
	PublicKey string `json:"public_key"`
}

// ethereumAddress is the last 20 bytes of keccak256(X || Y), lower-case and 0x-prefixed.
func ethereumAddress(pub *secp256k1.PublicKey) string {
	h := sha3.NewLegacyKeccak256()
	h.Write(pub.SerializeUncompressed()[1:])
	return "0x" + hex.EncodeToString(h.Sum(nil)[12:])
}

// checkAddress validates an address from a request path: lower-case, 0x-prefixed.
func checkAddress(address string) error {
	if !addressPattern.MatchString(address) {
		return errors.New("address must be a lower-case, 0x-prefixed 20-byte hex address")
	}
	return nil
}

func (b *backend) listKeys(ctx context.Context, req *logical.Request, _ *framework.FieldData) (*logical.Response, error) {
	keys, err := req.Storage.List(ctx, keysPrefix)
	if err != nil {
		return nil, fmt.Errorf("listing keys: %w", err)
	}
	return logical.ListResponse(keys), nil
}

func (b *backend) createKey(ctx context.Context, req *logical.Request, _ *framework.FieldData) (*logical.Response, error) {
	// Generation takes no input; refuse any field (e.g. a key to import) loudly.
	if len(req.Data) > 0 {
		return logical.ErrorResponse(errImportUnsupported.Error()), logical.ErrInvalidRequest
	}

	priv, err := secp256k1.GeneratePrivateKey()
	if err != nil {
		return nil, fmt.Errorf("generating key: %w", err)
	}
	defer priv.Zero()

	keyBytes := priv.Serialize()
	defer clear(keyBytes)

	pub := priv.PubKey()
	record := &key{
		Address:    ethereumAddress(pub),
		PrivateKey: hex.EncodeToString(keyBytes),
		PublicKey:  hex.EncodeToString(pub.SerializeUncompressed()[1:]),
	}

	entry, err := logical.StorageEntryJSON(keysPrefix+record.Address, record)
	if err != nil {
		return nil, fmt.Errorf("encoding key: %w", err)
	}
	if err := req.Storage.Put(ctx, entry); err != nil {
		return nil, fmt.Errorf("storing key: %w", err)
	}

	return &logical.Response{Data: map[string]interface{}{"address": record.Address}}, nil
}

func (b *backend) load(ctx context.Context, req *logical.Request, address string) (*key, error) {
	if err := checkAddress(address); err != nil {
		return nil, err
	}
	entry, err := req.Storage.Get(ctx, keysPrefix+address)
	if err != nil {
		return nil, fmt.Errorf("reading key: %w", err)
	}
	if entry == nil {
		return nil, nil
	}
	var record key
	if err := entry.DecodeJSON(&record); err != nil {
		return nil, fmt.Errorf("decoding key: %w", err)
	}
	return &record, nil
}

func (b *backend) keyExists(ctx context.Context, req *logical.Request, data *framework.FieldData) (bool, error) {
	record, err := b.load(ctx, req, data.Get("address").(string))
	if err != nil {
		return false, err
	}
	return record != nil, nil
}

func (b *backend) readKey(ctx context.Context, req *logical.Request, data *framework.FieldData) (*logical.Response, error) {
	record, err := b.load(ctx, req, data.Get("address").(string))
	if err != nil {
		return logical.ErrorResponse(err.Error()), logical.ErrInvalidRequest
	}
	if record == nil {
		return nil, nil
	}
	return &logical.Response{Data: map[string]interface{}{
		"address":   record.Address,
		"publicKey": record.PublicKey,
	}}, nil
}

func (b *backend) deleteKey(ctx context.Context, req *logical.Request, data *framework.FieldData) (*logical.Response, error) {
	address := data.Get("address").(string)
	if err := checkAddress(address); err != nil {
		return logical.ErrorResponse(err.Error()), logical.ErrInvalidRequest
	}
	if err := req.Storage.Delete(ctx, keysPrefix+address); err != nil {
		return nil, fmt.Errorf("deleting key: %w", err)
	}
	return nil, nil
}

func (b *backend) signDigest(ctx context.Context, req *logical.Request, data *framework.FieldData) (*logical.Response, error) {
	for field := range req.Data {
		if field != "digest" {
			return logical.ErrorResponse("unexpected field %q", field), logical.ErrInvalidRequest
		}
	}

	digestHex, _ := data.Get("digest").(string)
	if !digestPattern.MatchString(digestHex) {
		return logical.ErrorResponse("digest must be 32 bytes as 0x-prefixed hex"), logical.ErrInvalidRequest
	}
	digest, err := hex.DecodeString(digestHex[2:])
	if err != nil {
		return logical.ErrorResponse("digest is not valid hex"), logical.ErrInvalidRequest
	}

	record, err := b.load(ctx, req, data.Get("address").(string))
	if err != nil {
		return logical.ErrorResponse(err.Error()), logical.ErrInvalidRequest
	}
	if record == nil {
		return logical.ErrorResponse("key does not exist"), logical.ErrInvalidRequest
	}

	keyBytes, err := hex.DecodeString(record.PrivateKey)
	if err != nil || len(keyBytes) != 32 {
		clear(keyBytes)
		return nil, errors.New("stored key is malformed")
	}
	priv := secp256k1.PrivKeyFromBytes(keyBytes)
	clear(keyBytes)
	defer priv.Zero()

	signature, err := sign(priv, digest)
	if err != nil {
		return nil, err
	}
	return &logical.Response{Data: map[string]interface{}{
		"signature": "0x" + hex.EncodeToString(signature),
	}}, nil
}

// sign returns r || s || v (65 bytes) with v the recovery id 0 or 1 (go-ethereum's
// crypto.Sign format). RFC 6979 deterministic nonces; s is normalised to the lower half
// of the order (EIP-2).
func sign(priv *secp256k1.PrivateKey, digest []byte) ([]byte, error) {
	if len(digest) != 32 {
		return nil, errors.New("digest must be 32 bytes")
	}
	compact := ecdsa.SignCompact(priv, digest, false)
	// compact = [27 + recovery id] || r || s
	recovery := compact[0] - 27
	if recovery > 1 {
		return nil, errors.New("unexpected recovery id")
	}
	out := make([]byte, 65)
	copy(out, compact[1:])
	out[64] = recovery
	return out, nil
}
