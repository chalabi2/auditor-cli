package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/cosmos/cosmos-sdk/crypto/keys/secp256k1"

	cryptotypes "github.com/cosmos/cosmos-sdk/crypto/types"
)

const (
	collectionFile               = "collection.json"
	nonceFile                    = "nonce.bin"
	snapshotPayloadFile          = "snapshot_payload.pb"
	snapshotJSONFile             = "snapshot_payload.json"
	snapshotSigFile              = "snapshot_signature.bin"
	challengeSnapshotPayloadFile = "challenge_snapshot_payload.pb"
	challengeSnapshotJSONFile    = "challenge_snapshot_payload.json"
	challengeSnapshotSigFile     = "challenge_snapshot_signature.bin"
)

func validateCollectedArtifactLayout(artifactDir string, evidence EvidenceDocument) error {
	raw, err := os.ReadFile(filepath.Join(artifactDir, collectionFile))
	if err != nil {
		return fmt.Errorf("read %s: %w", collectionFile, err)
	}

	var collection collectionArtifact
	if err := json.Unmarshal(raw, &collection); err != nil {
		return fmt.Errorf("decode %s: %w", collectionFile, err)
	}

	nonce, err := os.ReadFile(filepath.Join(artifactDir, nonceFile))
	if err != nil {
		return fmt.Errorf("read %s: %w", nonceFile, err)
	}
	nonceRef := base64.StdEncoding.EncodeToString(nonce)
	if evidence.InventoryNonce != nonceRef {
		return fmt.Errorf("inventory nonce mismatch between evidence and %s", nonceFile)
	}
	if collection.InventoryNonce != "" && collection.InventoryNonce != nonceRef {
		return fmt.Errorf("inventory nonce mismatch between %s and %s", collectionFile, nonceFile)
	}

	payload, err := os.ReadFile(filepath.Join(artifactDir, snapshotPayloadFile))
	if err != nil {
		return fmt.Errorf("read %s: %w", snapshotPayloadFile, err)
	}
	payloadHash := sha256Ref(snapshotPayloadHash(payload))
	if evidence.SnapshotHash != payloadHash {
		return fmt.Errorf("snapshot hash mismatch between evidence and %s", snapshotPayloadFile)
	}
	if collection.SnapshotPayloadHash != "" && collection.SnapshotPayloadHash != payloadHash {
		return fmt.Errorf("snapshot hash mismatch between %s and %s", collectionFile, snapshotPayloadFile)
	}
	if collection.CommittedSnapshotHash != "" && collection.CommittedSnapshotHash != payloadHash {
		return fmt.Errorf("committed snapshot hash mismatch between %s and %s", collectionFile, snapshotPayloadFile)
	}

	signature, err := os.ReadFile(filepath.Join(artifactDir, snapshotSigFile))
	if err != nil {
		return fmt.Errorf("read %s: %w", snapshotSigFile, err)
	}
	if len(signature) == 0 {
		return fmt.Errorf("%s is empty", snapshotSigFile)
	}
	if err := validateSignatureArtifact(snapshotSigFile, signature, collection.Signature); err != nil {
		return err
	}
	if _, err := os.Stat(filepath.Join(artifactDir, snapshotJSONFile)); err != nil {
		return fmt.Errorf("read %s: %w", snapshotJSONFile, err)
	}

	challengePayload, err := os.ReadFile(filepath.Join(artifactDir, challengeSnapshotPayloadFile))
	if err != nil {
		return fmt.Errorf("read %s: %w", challengeSnapshotPayloadFile, err)
	}
	challengeHash := sha256Ref(snapshotPayloadHash(challengePayload))
	if evidence.ChallengeSnapshotHash != challengeHash {
		return fmt.Errorf("challenge snapshot hash mismatch between evidence and %s", challengeSnapshotPayloadFile)
	}
	if collection.ChallengeSnapshotHash != "" && collection.ChallengeSnapshotHash != challengeHash {
		return fmt.Errorf("challenge snapshot hash mismatch between %s and %s", collectionFile, challengeSnapshotPayloadFile)
	}
	challengeSignature, err := os.ReadFile(filepath.Join(artifactDir, challengeSnapshotSigFile))
	if err != nil {
		return fmt.Errorf("read %s: %w", challengeSnapshotSigFile, err)
	}
	if len(challengeSignature) == 0 {
		return fmt.Errorf("%s is empty", challengeSnapshotSigFile)
	}
	if err := validateSignatureArtifact(challengeSnapshotSigFile, challengeSignature, collection.ChallengeSignature); err != nil {
		return err
	}
	if _, err := os.Stat(filepath.Join(artifactDir, challengeSnapshotJSONFile)); err != nil {
		return fmt.Errorf("read %s: %w", challengeSnapshotJSONFile, err)
	}

	if shouldVerifySnapshotSignatures(collection, evidence) {
		pubKey, err := collectionProviderPubKey(collection)
		if err != nil {
			return err
		}
		if err := verifyProviderSignature(payload, signature, pubKey, evidence.Provider); err != nil {
			return fmt.Errorf("%s: %w", snapshotSigFile, err)
		}
		if err := verifyProviderSignature(challengePayload, challengeSignature, pubKey, evidence.Provider); err != nil {
			return fmt.Errorf("%s: %w", challengeSnapshotSigFile, err)
		}
	}

	if collection.Provider != "" && collection.Provider != evidence.Provider {
		return fmt.Errorf("provider mismatch between %s and evidence", collectionFile)
	}
	if collection.Auditor != "" && collection.Auditor != evidence.Auditor {
		return fmt.Errorf("auditor mismatch between %s and evidence", collectionFile)
	}
	if collection.AuditEscrowID != "" && !sameUint64String(collection.AuditEscrowID, evidence.AuditEscrowID) {
		return fmt.Errorf("audit escrow mismatch between %s and evidence", collectionFile)
	}
	if collection.ChainID != "" && collection.ChainID != evidence.ChainID {
		return fmt.Errorf("chain id mismatch between %s and evidence", collectionFile)
	}
	if collection.BlockHeight != "" && !sameUint64String(collection.BlockHeight, evidence.BlockHeight) {
		return fmt.Errorf("block height mismatch between %s and evidence", collectionFile)
	}

	return nil
}

func shouldVerifySnapshotSignatures(collection collectionArtifact, evidence EvidenceDocument) bool {
	if collection.SignatureVerified {
		return true
	}
	for _, check := range evidence.Checks {
		if check.Name == "inventory_signature_valid" && check.Status == "pass" {
			return true
		}
	}

	return false
}

func validateSignatureArtifact(file string, signature []byte, encoded string) error {
	if encoded == "" {
		return nil
	}

	expected, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return fmt.Errorf("decode %s signature from %s: %w", file, collectionFile, err)
	}
	if !bytes.Equal(signature, expected) {
		return fmt.Errorf("%s mismatch between %s and %s", file, collectionFile, file)
	}

	return nil
}

func collectionProviderPubKey(collection collectionArtifact) (cryptotypes.PubKey, error) {
	if collection.ProviderPubKey == "" {
		return nil, fmt.Errorf("%s missing provider_pubkey; re-collect evidence with a current auditor-cli", collectionFile)
	}
	if collection.ProviderPubKeyType == "" {
		return nil, fmt.Errorf("%s missing provider_pubkey_type; re-collect evidence with a current auditor-cli", collectionFile)
	}

	raw, err := base64.StdEncoding.DecodeString(collection.ProviderPubKey)
	if err != nil {
		return nil, fmt.Errorf("decode provider_pubkey from %s: %w", collectionFile, err)
	}

	switch {
	case strings.Contains(collection.ProviderPubKeyType, "secp256k1.PubKey"):
		return &secp256k1.PubKey{Key: raw}, nil
	default:
		return nil, fmt.Errorf("unsupported provider_pubkey_type %q", collection.ProviderPubKeyType)
	}
}
