package enode

import (
	"fmt"

	"github.com/cypherium/cypher/rlp"
	"github.com/syndtr/goleveldb/leveldb"
)

const (
	MaxCachedPQEndpoints = 128
	maxPQEndpointURLSize = 256
	maxPQEndpointCache   = 40 * 1024
	pqEndpointCacheKey   = "pq-dial-hints-v1:"
)

func pqCacheKey(domain []byte) ([]byte, error) {
	if len(domain) != 32 {
		return nil, fmt.Errorf("invalid PQ discovery domain length %d", len(domain))
	}
	return append([]byte(pqEndpointCacheKey), domain...), nil
}

// StorePQEndpoints stores bounded, ordered dial hints for one network domain.
// These are not signed discovery records, trusted peers, or static peers. A
// caller must authenticate the pinned ML-DSA identity again on every dial.
func (db *DB) StorePQEndpoints(domain []byte, nodes []*Node) error {
	key, err := pqCacheKey(domain)
	if err != nil {
		return err
	}
	if len(nodes) > MaxCachedPQEndpoints {
		return fmt.Errorf("too many cached PQ endpoints")
	}
	urls := make([]string, 0, len(nodes))
	seen := make(map[ID]bool, len(nodes))
	for _, node := range nodes {
		if node == nil || !node.IsPQEndpoint() || seen[node.ID()] {
			return fmt.Errorf("invalid or duplicate cached PQ endpoint")
		}
		url := node.String()
		if len(url) > maxPQEndpointURLSize {
			return fmt.Errorf("cached PQ endpoint is too long")
		}
		if _, err := parsePQEndpoint(url); err != nil {
			return err
		}
		seen[node.ID()] = true
		urls = append(urls, url)
	}
	encoded, err := rlp.EncodeToBytes(urls)
	if err != nil {
		return err
	}
	if len(encoded) > maxPQEndpointCache {
		return fmt.Errorf("cached PQ endpoints exceed byte limit")
	}
	return db.lvl.Put(key, encoded, nil)
}

// PQEndpoints loads dial hints for exactly one network domain. Bad individual
// entries are skipped; corrupt framing is reported for the caller to ignore.
func (db *DB) PQEndpoints(domain []byte) ([]*Node, error) {
	key, err := pqCacheKey(domain)
	if err != nil {
		return nil, err
	}
	encoded, err := db.lvl.Get(key, nil)
	if err == leveldb.ErrNotFound {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if len(encoded) > maxPQEndpointCache {
		return nil, fmt.Errorf("cached PQ endpoints exceed byte limit")
	}
	var urls []string
	if err := rlp.DecodeBytes(encoded, &urls); err != nil {
		return nil, err
	}
	nodes := make([]*Node, 0, MaxCachedPQEndpoints)
	seen := make(map[ID]bool)
	for _, url := range urls {
		if len(url) > maxPQEndpointURLSize {
			continue
		}
		node, err := parsePQEndpoint(url)
		if err != nil || seen[node.ID()] {
			continue
		}
		seen[node.ID()] = true
		nodes = append(nodes, node)
		if len(nodes) == MaxCachedPQEndpoints {
			break
		}
	}
	return nodes, nil
}
