/*
	Copyright NetFoundry Inc.

	Licensed under the Apache License, Version 2.0 (the "License");
	you may not use this file except in compliance with the License.
	You may obtain a copy of the License at

	https://www.apache.org/licenses/LICENSE-2.0

	Unless required by applicable law or agreed to in writing, software
	distributed under the License is distributed on an "AS IS" BASIS,
	WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
	See the License for the specific language governing permissions and
	limitations under the License.
*/

// Package redact renders secrets safe to log. It imports only the standard library so that
// every package, including the protocol packages, can use it.
package redact

import (
	"crypto/sha256"
	"encoding/hex"
)

// Token returns a non-reversible reference to a session, api session or JWT token,
// for use wherever the token would otherwise be logged.
func Token(token string) string {
	sum := sha256.Sum256([]byte(token))
	return "sha256:" + hex.EncodeToString(sum[:6])
}
