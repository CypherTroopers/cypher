package types

import (
	"encoding/json"
	"errors"

	"github.com/cypherium/cypher/common/hexutil"
)

// MarshalJSON exposes opaque certificates and signer masks as the same hex
// byte strings used by the other block RPC fields.
func (info SignInfo) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		Signature  hexutil.Bytes `json:"signature"`
		Exceptions hexutil.Bytes `json:"exceptions"`
	}{info.Signature, info.Exceptions})
}

func (info *SignInfo) UnmarshalJSON(input []byte) error {
	var decoded struct {
		Signature  *hexutil.Bytes `json:"signature"`
		Exceptions *hexutil.Bytes `json:"exceptions"`
	}
	if err := json.Unmarshal(input, &decoded); err != nil {
		return err
	}
	if decoded.Signature == nil || decoded.Exceptions == nil {
		return errors.New("signInfo requires signature and exceptions")
	}
	info.Signature, info.Exceptions = *decoded.Signature, *decoded.Exceptions
	return nil
}
