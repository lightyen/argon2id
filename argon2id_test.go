package argon2id

import (
	"bytes"
	"regexp"
	"testing"
)

func TestCreateHash(t *testing.T) {
	hashRX, err := regexp.Compile(`^\$argon2id\$v=19\$m=65536,t=1,p=[0-9]{1,4}\$[A-Za-z0-9+/]{22}\$[A-Za-z0-9+/]{43}$`)
	if err != nil {
		t.Fatal(err)
	}

	hash1, err := CreateHash("pa$$word", DefaultParams)
	if err != nil {
		t.Fatal(err)
	}

	if !hashRX.Match(hash1) {
		t.Errorf("hash %q not in correct format", hash1)
	}

	hash2, err := CreateHash("pa$$word", DefaultParams)
	if err != nil {
		t.Fatal(err)
	}

	if string(hash1) == string(hash2) {
		t.Error("hashes must be unique")
	}
}

func TestCreateHashBytes(t *testing.T) {
	hashRX, err := regexp.Compile(`^\$argon2id\$v=19\$m=65536,t=1,p=[0-9]{1,4}\$[A-Za-z0-9+/]{22}\$[A-Za-z0-9+/]{43}$`)
	if err != nil {
		t.Fatal(err)
	}

	password, err := generateRandomBytes(16)
	if err != nil {
		t.Fatal(err)
	}

	hash1, err := CreateHash(password, DefaultParams)
	if err != nil {
		t.Fatal(err)
	}

	if !hashRX.Match(hash1) {
		t.Errorf("hash %q not in correct format", hash1)
	}

	hash2, err := CreateHash(password, DefaultParams)
	if err != nil {
		t.Fatal(err)
	}

	if string(hash1) == string(hash2) {
		t.Error("hashes must be unique")
	}
}

func TestComparePasswordAndHash(t *testing.T) {
	hash, err := CreateHash("pa$$word", DefaultParams)
	if err != nil {
		t.Fatal(err)
	}

	match, err := ComparePasswordAndHash("pa$$word", hash)
	if err != nil {
		t.Fatal(err)
	}

	if !match {
		t.Error("expected password and hash to match")
	}

	match, err = ComparePasswordAndHash("otherPa$$word", hash)
	if err != nil {
		t.Fatal(err)
	}

	if match {
		t.Error("expected password and hash to not match")
	}
}

const bugHash = "$argon2id$v=19$m=65536,t=1,p=2$UDk0zEuIzbt0x3bwkf8Bgw$ihSfHWUJpTgDvNWiojrgcN4E0pJdUVmqCEdRZesx9tE"

func TestComparePasswordAndHashBytes(t *testing.T) {
	password, err := generateRandomBytes(16)
	if err != nil {
		t.Fatal(err)
	}

	hash, err := CreateHash(password, DefaultParams)
	if err != nil {
		t.Fatal(err)
	}

	match, err := ComparePasswordAndHash(password, hash)
	if err != nil {
		t.Fatal(err)
	}

	if !match {
		t.Error("expected password and hash to match")
	}

	otherPassword, err := generateRandomBytes(16)
	if err != nil {
		t.Fatal(err)
	}

	match, err = ComparePasswordAndHash(otherPassword, hash)
	if err != nil {
		t.Fatal(err)
	}

	if match {
		t.Error("expected password and hash to not match")
	}
}

func TestDecodeHash(t *testing.T) {
	bugHash := []byte(bugHash)
	hash, err := CreateHash("pa$$word", DefaultParams)
	if err != nil {
		t.Fatal(err)
	}

	params, err := DecodeHash(hash)
	if err != nil {
		t.Fatal(err)
	}
	if params.Params() != *DefaultParams {
		t.Fatalf("expected %#v got %#v", *DefaultParams, *params)
	}

	for _, c := range []string{"v", "m", "t", "p"} {
		re := regexp.MustCompile("([$,])(" + c + "=[^$,]+)")
		_, err = DecodeHash(re.ReplaceAll(bugHash, []byte("$1JUNK+$2")))
		if err == nil {
			t.Fatalf("leading %s key junk should fail decode", c)
		}
		_, err = DecodeHash(re.ReplaceAll(bugHash, []byte("$1$2+JUNK")))
		if err == nil {
			t.Fatalf("trailing %s value junk should fail decode", c)
		}
	}

	i := bytes.LastIndex(bugHash, []byte{'$'})

	_, err = DecodeHash(append(append(bugHash[:i], []byte("\r$\n")...), bugHash[i+1:]...))
	if err == nil {
		t.Fatalf(`\r and \n in base64 data should fail decode`)
	}
}

func TestDecodeHashBytes(t *testing.T) {
	password, err := generateRandomBytes(16)
	if err != nil {
		t.Fatal(err)
	}

	hash, err := CreateHash(password, DefaultParams)
	if err != nil {
		t.Fatal(err)
	}

	params, err := DecodeHash(hash)
	if err != nil {
		t.Fatal(err)
	}
	if params.Params() != *DefaultParams {
		t.Fatalf("expected %#v got %#v", *DefaultParams, *params)
	}
}

func TestCheckHash(t *testing.T) {
	hash, err := CreateHash("pa$$word", DefaultParams)
	if err != nil {
		t.Fatal(err)
	}

	ok, params, err := CheckHash("pa$$word", hash)
	if err != nil {
		t.Fatal(err)
	}
	if !ok {
		t.Fatal("expected password to match")
	}
	if params.Params() != *DefaultParams {
		t.Fatalf("expected %#v got %#v", *DefaultParams, *params)
	}
}

func TestCheckHashBytes(t *testing.T) {
	password, err := generateRandomBytes(16)
	if err != nil {
		t.Fatal(err)
	}

	hash, err := CreateHash(password, DefaultParams)
	if err != nil {
		t.Fatal(err)
	}

	ok, params, err := CheckHash(password, hash)
	if err != nil {
		t.Fatal(err)
	}
	if !ok {
		t.Fatal("expected password to match")
	}
	if params.Params() != *DefaultParams {
		t.Fatalf("expected %#v got %#v", *DefaultParams, *params)
	}
}

func TestStrictDecoding(t *testing.T) {
	bugHash := []byte(bugHash)
	ok, _, err := CheckHash("bug", bugHash)
	if err != nil {
		t.Fatal(err)
	}
	if !ok {
		t.Fatal("expected password to match")
	}

	// changed one last character of the hash
	ok, _, err = CheckHash("bug", append(bugHash[:len(bugHash)-1], 'F'))
	if err == nil {
		t.Fatal("Hash validation should fail")
	}

	if ok {
		t.Fatal("Hash validation should fail")
	}
}

func TestVariant(t *testing.T) {
	// Hash contains wrong variant
	_, _, err := CheckHash("pa$$word", []byte("$argon2i$v=19$m=65536,t=1,p=2$mFe3kxhovyEByvwnUtr0ow$nU9AqnoPfzMOQhCHa9BDrQ+4bSfj69jgtvGu/2McCxU"))
	if err != ErrIncompatibleVariant {
		t.Fatalf("expected error %s", ErrIncompatibleVariant)
	}
}
