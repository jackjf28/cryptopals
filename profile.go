package cryptopals

import (
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

type KeyValuePairs map[string]string

func parseKeyValuePairs(s string) (KeyValuePairs, error) {
	m := make(map[string]string)
	kvpStrings := strings.SplitSeq(s, "&")
	for kvpString := range kvpStrings {
		kvp := strings.Split(kvpString, "=")
		if len(kvp) != 2 {
			return nil, fmt.Errorf("expected kvp len of 2. got %v", len(kvp))
		}
		m[kvp[0]] = kvp[1]
	}

	return m, nil
}

type Profile struct {
	Email string
	ID    int
	Role  string
}

func profile_for(email string) ([]byte, error) {
	profile := NewProfile(email)
	bs, err := profile.EncryptProfile()
	if err != nil {
		return nil, errors.New("error encrypting profile")
	}
	return bs, nil
}

func NewProfile(email string) *Profile {
	return &Profile{
		Email: strings.NewReplacer("&", "", "=", "").Replace(email),
		ID:    10,
		Role:  "user",
	}
}

func (p Profile) String() string {
	return fmt.Sprintf("email=%v&id=%v&role=%v", p.Email, p.ID, p.Role)
}

const hexKey = "cfdebfc1ffccac323c1048f0c34b5d27"

func (p Profile) EncryptProfile() ([]byte, error) {
	key, err := hex.DecodeString(hexKey)
	if err != nil {
		return nil, err
	}
	paddedProfile, err := pkcs7Padding([]byte(p.String()), 16)
	if err != nil {
		return nil, fmt.Errorf("error padding input: %v", err)
	}
	encryptedProfile, err := aesECBModeEncrypt(key, paddedProfile, nil)
	if err != nil {
		return nil, err
	}
	return encryptedProfile, nil
}

func DecryptProfile(encryptedProfile []byte) (*Profile, error) {
	key, err := hex.DecodeString(hexKey)
	if err != nil {
		return nil, err
	}
	decryptedProfile, err := aesECBModeDecrypt(key, encryptedProfile, nil)
	if err != nil {
		return nil, err
	}
	strippedProfile, err := stripPkcs7Padding(decryptedProfile)
	if err != nil {
		return nil, err
	}

	kvps, err := parseKeyValuePairs(string(strippedProfile))
	if err != nil {
		return nil, err
	}

	id, err := strconv.Atoi(kvps["id"])
	if err != nil {
		return nil, err
	}

	return &Profile{
		Email: kvps["email"],
		ID:    id,
		Role:  kvps["role"],
	}, nil
}
