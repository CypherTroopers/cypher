package params

import (
	"encoding/json"
	"math/big"
	"testing"

	"github.com/cypherium/cypher/common"
)

func TestMainnetForkHistory(t *testing.T) {
	if MainnetChainConfig.ChainID.Cmp(big.NewInt(16166)) != 0 {
		t.Fatalf("chain ID mismatch: have %s, want 16166", MainnetChainConfig.ChainID)
	}
	if MainnetChainConfig.DAOForkBlock != nil || MainnetChainConfig.DAOForkSupport {
		t.Fatalf("DAO fork must remain disabled: block=%v support=%t", MainnetChainConfig.DAOForkBlock, MainnetChainConfig.DAOForkSupport)
	}
	if err := MainnetChainConfig.CheckConfigForkOrder(); err != nil {
		t.Fatalf("invalid fork order: %v", err)
	}
	for _, test := range []struct {
		block  int64
		active bool
	}{
		{0, false},
		{182529, false},
		{182530, true},
	} {
		number := big.NewInt(test.block)
		checks := map[string]bool{
			"Homestead":      MainnetChainConfig.IsHomestead(number),
			"EIP150":         MainnetChainConfig.IsEIP150(number),
			"EIP155":         MainnetChainConfig.IsEIP155(number),
			"EIP158":         MainnetChainConfig.IsEIP158(number),
			"Byzantium":      MainnetChainConfig.IsByzantium(number),
			"Constantinople": MainnetChainConfig.IsConstantinople(number),
			"Petersburg":     MainnetChainConfig.IsPetersburg(number),
			"Istanbul":       MainnetChainConfig.IsIstanbul(number),
			"MuirGlacier":    MainnetChainConfig.IsMuirGlacier(number),
		}
		for fork, active := range checks {
			if active != test.active {
				t.Errorf("%s at block %d: have %t, want %t", fork, test.block, active, test.active)
			}
		}
		if MainnetChainConfig.IsDAOFork(number) {
			t.Errorf("DAO fork unexpectedly active at block %d", test.block)
		}
	}
	for _, fork := range MainnetChainConfig.pqForks() {
		if fork.block != nil {
			t.Fatalf("production %s must remain unscheduled until its height is agreed", fork.name)
		}
	}
	if MainnetChainConfig.PQMigrationDelayBlocks != 0 {
		t.Fatal("production migration confirmations must remain unspecified")
	}
	rules := MainnetChainConfig.Rules(new(big.Int).SetUint64(^uint64(0)))
	if rules.IsPQ || rules.IsPQKeyRegistration || rules.IsPQConsensus || rules.IsPQTx ||
		rules.IsPQDefault || rules.IsPQRetireLegacy || rules.IsPQStarkQC {
		t.Fatal("an unscheduled production phase became active")
	}
	wantEIP150Hash := common.HexToHash("0x37865ef3c30acc4149e8dd8d0668451c675dd8426039eeec0d7398f26861708e")
	if MainnetChainConfig.EIP150Hash != wantEIP150Hash {
		t.Fatalf("EIP150 hash mismatch: have %s, want %s", MainnetChainConfig.EIP150Hash, wantEIP150Hash)
	}
}

func TestIsCypheriumMainnet(t *testing.T) {
	if !IsCypheriumMainnet(MainnetChainConfig, MainnetGenesisHash) {
		t.Fatal("mainnet identity rejected")
	}
	otherConfig := *MainnetChainConfig
	otherConfig.ChainID = big.NewInt(1)
	if IsCypheriumMainnet(&otherConfig, MainnetGenesisHash) {
		t.Fatal("mainnet rule leaked to another chain ID")
	}
	otherGenesis := MainnetGenesisHash
	otherGenesis[31] ^= 1
	if IsCypheriumMainnet(MainnetChainConfig, otherGenesis) {
		t.Fatal("mainnet rule leaked to another genesis")
	}
	if IsCypheriumMainnet(nil, MainnetGenesisHash) {
		t.Fatal("nil config identified as mainnet")
	}
}

func TestPQForkOrder(t *testing.T) {
	tests := []struct {
		name        string
		base        *ChainConfig
		pqHeights   [4]*big.Int
		registry    *big.Int
		keyBlock    *big.Int
		wantInvalid bool
	}{
		{name: "mainnet", base: MainnetChainConfig, pqHeights: [4]*big.Int{big.NewInt(450000)}},
		{name: "yolo without PQ", base: YoloV1ChainConfig},
		{name: "independent key block checks", base: MainnetChainConfig, pqHeights: [4]*big.Int{big.NewInt(450000)}, keyBlock: big.NewInt(450001)},
		{name: "reversed phases", base: MainnetChainConfig, pqHeights: [4]*big.Int{big.NewInt(450001), big.NewInt(450000)}, registry: big.NewInt(449999), wantInvalid: true},
		{name: "P2 cannot skip P0 or equal P1", base: MainnetChainConfig, pqHeights: [4]*big.Int{nil, big.NewInt(450000), big.NewInt(450000)}, registry: big.NewInt(449999), wantInvalid: true},
		{name: "dual consensus without registration", base: MainnetChainConfig, pqHeights: [4]*big.Int{nil, big.NewInt(450000)}, wantInvalid: true},
		{name: "before Istanbul", base: MainnetChainConfig, pqHeights: [4]*big.Int{big.NewInt(182529)}, wantInvalid: true},
		{name: "out of range", base: MainnetChainConfig, pqHeights: [4]*big.Int{new(big.Int).Lsh(big.NewInt(1), 64)}, wantInvalid: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			config := *tt.base
			config.PQBlock, config.PQConsensusBlock, config.PQTxBlock, config.PQDefaultBlock =
				tt.pqHeights[0], tt.pqHeights[1], tt.pqHeights[2], tt.pqHeights[3]
			config.KeyBlockValidationBlock = tt.keyBlock
			config.PQKeyRegistrationBlock = tt.registry
			config.PQRetireLegacyBlock = nil
			config.PQStarkQCBlock = nil
			if err := config.CheckConfigForkOrder(); (err != nil) != tt.wantInvalid {
				t.Fatalf("CheckConfigForkOrder() = %v, want invalid=%t", err, tt.wantInvalid)
			}
		})
	}
}

func TestPQRulesAndJSON(t *testing.T) {
	config := ChainConfig{}
	nilJSON, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(nilJSON, &fields); err != nil {
		t.Fatal(err)
	}
	for _, fork := range config.pqForks() {
		if _, exists := fields[fork.name]; exists || fork.block != nil {
			t.Errorf("unset fork %s was unexpectedly specified", fork.name)
		}
	}

	config.PQBlock = big.NewInt(450000)
	config.PQKeyRegistrationBlock = big.NewInt(455000)
	config.PQConsensusBlock = big.NewInt(460000)
	config.PQTxBlock = big.NewInt(470000)
	config.PQDefaultBlock = big.NewInt(480000)
	config.PQMigrationDelayBlocks = 1000
	config.PQRetireLegacyBlock = big.NewInt(490000)
	config.PQStarkQCBlock = big.NewInt(465000)
	encoded, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	var restored ChainConfig
	if err := json.Unmarshal(encoded, &restored); err != nil {
		t.Fatal(err)
	}
	if restored.PQMigrationDelayBlocks != 1000 {
		t.Fatal("PQ migration delay did not round-trip")
	}
	restoredForks := restored.pqForks()
	for i, fork := range config.pqForks() {
		if got := restoredForks[i].block; !configNumEqual(got, fork.block) {
			t.Errorf("%s after JSON round trip = %v, want %v", fork.name, got, fork.block)
		}
	}
	for _, height := range []*big.Int{
		nil, big.NewInt(449999), big.NewInt(450000), big.NewInt(450001),
		big.NewInt(454999), big.NewInt(455000), big.NewInt(455001),
		big.NewInt(459999), big.NewInt(460000), big.NewInt(460001),
		big.NewInt(464999), big.NewInt(465000), big.NewInt(465001),
		big.NewInt(469999), big.NewInt(470000), big.NewInt(470001),
		big.NewInt(479999), big.NewInt(480000), big.NewInt(480001),
		big.NewInt(489999), big.NewInt(490000), big.NewInt(490001),
		big.NewInt(499999), big.NewInt(500000), big.NewInt(500001),
	} {
		rules := restored.Rules(height)
		active := [...]bool{rules.IsPQ, rules.IsPQKeyRegistration, rules.IsPQConsensus, rules.IsPQTx, rules.IsPQDefault, rules.IsPQRetireLegacy, rules.IsPQStarkQC}
		for i, fork := range config.pqForks() {
			want := height != nil && height.Cmp(fork.block) >= 0
			if active[i] != want {
				t.Errorf("%s rule at %v = %t, want %t", fork.name, height, active[i], want)
			}
		}
	}
}

func TestPQKeyRegistrationForkSchedule(t *testing.T) {
	previous := *MainnetChainConfig
	previous.PQBlock = big.NewInt(449999)
	previous.PQKeyRegistrationBlock = nil
	previous.PQConsensusBlock = nil
	previous.PQTxBlock = nil
	previous.PQDefaultBlock = nil
	previous.PQMigrationDelayBlocks = 0
	previous.PQRetireLegacyBlock = nil
	previous.PQStarkQCBlock = nil
	config := previous
	config.PQKeyRegistrationBlock = big.NewInt(450000)
	config.PQConsensusBlock = big.NewInt(450001)
	if err := config.CheckConfigForkOrder(); err != nil {
		t.Fatal(err)
	}
	if err := previous.CheckPQForkCompatibility(&config, big.NewInt(449999)); err != nil {
		t.Fatal(err)
	}
	if err := previous.CheckPQForkCompatibility(&config, big.NewInt(450000)); err == nil {
		t.Fatal("accepted a changed registration rule at the saved head")
	}
	config.PQConsensusBlock = big.NewInt(450000)
	if err := config.CheckConfigForkOrder(); err == nil {
		t.Fatal("allowed registration and dual-signature enforcement at the same height")
	}
}

func TestPQMigrationForkSchedule(t *testing.T) {
	config := *MainnetChainConfig
	config.PQBlock = big.NewInt(449997)
	config.PQConsensusBlock = nil
	config.PQRetireLegacyBlock = nil
	config.PQStarkQCBlock = nil
	config.PQTxBlock = big.NewInt(450000)
	config.PQDefaultBlock = big.NewInt(450010)
	config.PQMigrationDelayBlocks = 5
	if err := config.CheckConfigForkOrder(); err == nil {
		t.Fatal("migration freeze without PQ consensus was accepted")
	}
	config.PQKeyRegistrationBlock = big.NewInt(449998)
	config.PQConsensusBlock = big.NewInt(449999)
	config.PQStarkQCBlock = big.NewInt(450000)
	if err := config.CheckConfigForkOrder(); err != nil {
		t.Fatal(err)
	}
	changed := config
	changed.PQTxBlock = config.PQDefaultBlock
	if err := changed.CheckConfigForkOrder(); err == nil {
		t.Fatal("freeze without a preceding commitment window was accepted")
	}
	changed = config
	changed.PQMigrationDelayBlocks = 0
	if err := changed.CheckConfigForkOrder(); err == nil {
		t.Fatal("freeze without a maturity delay was accepted")
	}
	changed.PQMigrationDelayBlocks = 6
	if err := config.CheckPQForkCompatibility(&changed, big.NewInt(449999)); err != nil {
		t.Fatalf("could not configure maturity before its schedule became active: %v", err)
	}
	if err := config.CheckPQForkCompatibility(&changed, big.NewInt(450000)); err == nil {
		t.Fatal("changed maturity rule after commitments became active")
	}
}

func TestPQRetireLegacyFork(t *testing.T) {
	config := *MainnetChainConfig
	config.PQBlock = big.NewInt(450000)
	config.PQKeyRegistrationBlock = big.NewInt(450001)
	config.PQConsensusBlock = big.NewInt(450002)
	config.PQTxBlock = big.NewInt(450003)
	config.PQDefaultBlock = big.NewInt(450005)
	config.PQMigrationDelayBlocks = 3
	config.PQRetireLegacyBlock = big.NewInt(450008)
	config.PQStarkQCBlock = big.NewInt(450003)
	if err := config.CheckConfigForkOrder(); err != nil {
		t.Fatal(err)
	}
	unscheduled := config
	unscheduled.PQRetireLegacyBlock = nil
	if config.Rules(big.NewInt(450007)).IsPQRetireLegacy ||
		!config.Rules(big.NewInt(450008)).IsPQRetireLegacy ||
		unscheduled.IsPQRetireLegacy(big.NewInt(450008)) {
		t.Fatal("retirement did not respect its configured height")
	}
	changed := config
	changed.PQRetireLegacyBlock = big.NewInt(450007)
	if err := changed.CheckConfigForkOrder(); err == nil {
		t.Fatal("cutoff closed before the last eligible commitment could mature")
	}
	changed.PQRetireLegacyBlock = big.NewInt(450009)
	if err := config.CheckPQForkCompatibility(&changed, big.NewInt(450007)); err != nil {
		t.Fatalf("future schedule change: %v", err)
	}
	if err := config.CheckPQForkCompatibility(&changed, big.NewInt(450008)); err == nil {
		t.Fatal("retirement schedule was changed after activation")
	}
}

func TestPQStarkQCForkSchedule(t *testing.T) {
	config := pqRoadmapTestConfig()
	if err := config.CheckConfigForkOrder(); err != nil {
		t.Fatal(err)
	}
	for _, height := range []int64{450002, 450003, 450004} {
		if got := config.IsPQStarkQC(big.NewInt(height)); got != (height >= 450003) {
			t.Errorf("STARK activation at %d = %t", height, got)
		}
	}
	unscheduled := config
	unscheduled.PQStarkQCBlock = nil
	if err := unscheduled.CheckPQForkCompatibility(&config, big.NewInt(450002)); err != nil {
		t.Fatalf("future STARK QC fork schedule: %v", err)
	}
	if err := unscheduled.CheckPQForkCompatibility(&config, config.PQStarkQCBlock); err == nil {
		t.Fatal("allowed a new STARK QC schedule at the stored head")
	}
}

func pqRoadmapTestConfig() ChainConfig {
	config := *MainnetChainConfig
	config.PQBlock = big.NewInt(450000)
	config.PQKeyRegistrationBlock = big.NewInt(450001)
	config.PQConsensusBlock = big.NewInt(450002)
	config.PQStarkQCBlock = big.NewInt(450003)
	config.PQTxBlock = big.NewInt(450003)
	config.PQMigrationDelayBlocks = 3
	config.PQDefaultBlock = big.NewInt(450005)
	config.PQRetireLegacyBlock = big.NewInt(450008)
	return config
}

func TestPQRoadmapPartialSchedules(t *testing.T) {
	full := pqRoadmapTestConfig()
	for _, phase := range []string{"unset", "P0", "P1", "P2", "P3", "complete"} {
		t.Run(phase, func(t *testing.T) {
			config := *MainnetChainConfig
			if phase != "unset" {
				config.PQBlock = full.PQBlock
				config.PQKeyRegistrationBlock = full.PQKeyRegistrationBlock
			}
			if phase == "P1" || phase == "P2" || phase == "P3" || phase == "complete" {
				config.PQConsensusBlock = full.PQConsensusBlock
			}
			if phase == "P2" || phase == "P3" || phase == "complete" {
				config.PQStarkQCBlock = full.PQStarkQCBlock
				config.PQTxBlock = full.PQTxBlock
				config.PQMigrationDelayBlocks = full.PQMigrationDelayBlocks
			}
			if phase == "P3" || phase == "complete" {
				config.PQDefaultBlock = full.PQDefaultBlock
			}
			if phase == "complete" {
				config.PQRetireLegacyBlock = full.PQRetireLegacyBlock
			}
			if err := config.CheckConfigForkOrder(); err != nil {
				t.Fatal(err)
			}
			if err := MainnetChainConfig.CheckPQForkCompatibility(&config, big.NewInt(449999)); err != nil {
				t.Fatalf("could not add future %s schedule: %v", phase, err)
			}
			if phase == "P2" && (!config.IsPQStarkQC(big.NewInt(450003)) || config.IsPQDefault(big.NewInt(999999))) {
				t.Fatal("P2 requires or prematurely activates P3")
			}
		})
	}
}

func TestPQRoadmapRejectsMissingOrReversedPhases(t *testing.T) {
	tests := []struct {
		name string
		edit func(*ChainConfig)
	}{
		{"registration without P0", func(c *ChainConfig) { c.PQBlock = nil }},
		{"registration before P0", func(c *ChainConfig) { c.PQKeyRegistrationBlock = big.NewInt(449999) }},
		{"P1 without registration", func(c *ChainConfig) { c.PQKeyRegistrationBlock = nil }},
		{"P1 equals registration", func(c *ChainConfig) { c.PQConsensusBlock = c.PQKeyRegistrationBlock }},
		{"P2 without P1", func(c *ChainConfig) { c.PQConsensusBlock = nil }},
		{"STARK equals P1", func(c *ChainConfig) { c.PQStarkQCBlock = c.PQConsensusBlock }},
		{"migration equals P1", func(c *ChainConfig) { c.PQTxBlock = c.PQConsensusBlock }},
		{"migration without confirmations", func(c *ChainConfig) { c.PQMigrationDelayBlocks = 0 }},
		{"P3 without STARK", func(c *ChainConfig) { c.PQStarkQCBlock = nil }},
		{"P3 before STARK", func(c *ChainConfig) { c.PQStarkQCBlock = big.NewInt(450006) }},
		{"P3 equals STARK", func(c *ChainConfig) { c.PQStarkQCBlock = c.PQDefaultBlock }},
		{"P3 without migration", func(c *ChainConfig) { c.PQTxBlock = nil }},
		{"P3 equals migration", func(c *ChainConfig) { c.PQTxBlock = c.PQDefaultBlock }},
		{"retirement before maturity", func(c *ChainConfig) { c.PQRetireLegacyBlock = big.NewInt(450007) }},
		{"negative STARK", func(c *ChainConfig) { c.PQStarkQCBlock = big.NewInt(-1) }},
		{"STARK overflows uint64", func(c *ChainConfig) { c.PQStarkQCBlock = new(big.Int).Lsh(big.NewInt(1), 64) }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			config := pqRoadmapTestConfig()
			tt.edit(&config)
			if err := config.CheckConfigForkOrder(); err == nil {
				t.Fatal("invalid roadmap schedule accepted")
			}
		})
	}
}

func TestPQHistoricalScheduleCannotBeRemoved(t *testing.T) {
	config := pqRoadmapTestConfig()
	for _, fork := range config.pqForks() {
		t.Run(fork.name, func(t *testing.T) {
			changed := config
			switch fork.name {
			case "pqBlock":
				changed.PQBlock = nil
			case "pqKeyRegistrationBlock":
				changed.PQKeyRegistrationBlock = nil
			case "pqConsensusBlock":
				changed.PQConsensusBlock = nil
			case "pqTxBlock":
				changed.PQTxBlock = nil
			case "pqDefaultBlock":
				changed.PQDefaultBlock = nil
			case "pqRetireLegacyBlock":
				changed.PQRetireLegacyBlock = nil
			case "pqStarkQCBlock":
				changed.PQStarkQCBlock = nil
			}
			if err := config.CheckPQForkCompatibility(&changed, new(big.Int).Sub(fork.block, big.NewInt(1))); err != nil {
				t.Fatalf("future schedule removal: %v", err)
			}
			if err := config.CheckPQForkCompatibility(&changed, fork.block); err == nil {
				t.Fatal("active schedule removal accepted")
			}
		})
	}
}

func TestBlackAddressActivation(t *testing.T) {
	tests := []struct {
		address  string
		block    uint64
		wantTo   bool
		wantFrom bool
	}{
		{"0x5561dcdc624eeb569e42698017b632a49a177fee", 139975, false, false},
		{"0x5561dcdc624eeb569e42698017b632a49a177fee", 139976, true, false},
		{"0x5561dcdc624eeb569e42698017b632a49a177fee", 286278, true, true},
		{"0xdc97e8ca50691596039e7428f6ce5d5cc43c6d17", 286277, false, false},
		{"0xdc97e8ca50691596039e7428f6ce5d5cc43c6d17", 286278, true, true},
		{"0x43eb8148fcfba29263d7955e9091b51970cb8c67", 286277, false, false},
		{"0x43eb8148fcfba29263d7955e9091b51970cb8c67", 286278, true, true},
		{"0x0000000000000000000000000000000000000001", 286278, false, false},
	}
	for _, test := range tests {
		address := common.HexToAddress(test.address)
		if have := IsBlackAddressToActive(address, test.block); have != test.wantTo {
			t.Errorf("to address %s at block %d: have %t, want %t", test.address, test.block, have, test.wantTo)
		}
		if have := IsBlackAddressFromActive(address, test.block); have != test.wantFrom {
			t.Errorf("from address %s at block %d: have %t, want %t", test.address, test.block, have, test.wantFrom)
		}
	}
	if HasActiveBlackAddressFromRule(286277) {
		t.Fatal("sender rule active before block 286278")
	}
	if !HasActiveBlackAddressFromRule(286278) {
		t.Fatal("sender rule inactive at block 286278")
	}
}
