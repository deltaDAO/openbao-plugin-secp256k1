// Copyright © 2020 Kaleido
// Modifications copyright © 2026 deltaDAO: new API (keys, sign a digest); removed key
// import, key export and transaction building. See CHANGELOG.md.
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
	"github.com/openbao/openbao/sdk/v2/framework"
	"github.com/openbao/openbao/sdk/v2/logical"
)

//	LIST   keys                  list key addresses
//	POST   keys                  generate a new key inside OpenBao (no fields)
//	GET    keys/<address>        address and public key
//	DELETE keys/<address>        delete a key (administrators only, by policy)
//	POST   keys/<address>/sign   sign a 32-byte digest: {digest: 0x<64 hex>}
//
// A key's address is its Ethereum address (lower-case, 0x-prefixed).
func paths(b *backend) []*framework.Path {
	return []*framework.Path{
		{
			Pattern: "keys/?$",
			Callbacks: map[logical.Operation]framework.OperationFunc{
				logical.ListOperation:   b.listKeys,
				logical.UpdateOperation: b.createKey,
			},
			HelpSynopsis:    "List keys, or generate a new key.",
			HelpDescription: "LIST returns the key addresses. POST generates a new secp256k1 key inside OpenBao and returns its address. Importing a key is not supported.",
		},
		{
			Pattern: "keys/" + framework.GenericNameRegex("address") + "$",
			Fields: map[string]*framework.FieldSchema{
				"address": {Type: framework.TypeString, Description: "Key address (lower-case, 0x-prefixed)."},
			},
			ExistenceCheck: b.keyExists,
			Callbacks: map[logical.Operation]framework.OperationFunc{
				logical.ReadOperation:   b.readKey,
				logical.DeleteOperation: b.deleteKey,
			},
			HelpSynopsis:    "Read or delete a key.",
			HelpDescription: "GET returns the address and the uncompressed public key. DELETE removes the key permanently.",
		},
		{
			Pattern: "keys/" + framework.GenericNameRegex("address") + "/sign$",
			Fields: map[string]*framework.FieldSchema{
				"address": {Type: framework.TypeString, Description: "Key address (lower-case, 0x-prefixed)."},
				"digest":  {Type: framework.TypeString, Description: "The 32-byte digest to sign, as 0x-prefixed hex."},
			},
			Callbacks: map[logical.Operation]framework.OperationFunc{
				logical.UpdateOperation: b.signDigest,
			},
			HelpSynopsis:    "Sign a 32-byte digest.",
			HelpDescription: "Returns the 65-byte signature r || s || v as 0x-prefixed hex, with v the recovery id (0 or 1) and s in the lower half of the curve order.",
		},
	}
}
