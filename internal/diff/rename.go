package diff

import (
	"sort"
	"strings"

	"github.com/yun87457-web/pgseal/internal/model"
)

const (
	renameThreshold = 0.8
	renameMaxPairs  = 250000
)

type renamePair struct {
	b, a      *model.Table
	heuristic bool
	score     float64
}

// matchRenames pairs dropped and added tables. Exact (same OID) matches are
// taken first (same database); remaining candidates use a weighted
// mutual-best-match heuristic (cross-environment, score >= 0.8).
func matchRenames(dropped, added []*model.Table) ([]renamePair, []*model.Table, []*model.Table) {
	if len(dropped) == 0 || len(added) == 0 {
		return nil, dropped, added
	}
	var pairs []renamePair
	usedD := make([]bool, len(dropped))
	usedA := make([]bool, len(added))

	byOID := map[uint32]int{}
	for j, a := range added {
		if a.OID == 0 {
			continue
		}
		if cur, ok := byOID[a.OID]; !ok || a.QualifiedName() < added[cur].QualifiedName() {
			byOID[a.OID] = j
		}
	}
	for i, b := range dropped {
		if b.OID == 0 {
			continue
		}
		if j, ok := byOID[b.OID]; ok && !usedA[j] {
			usedD[i], usedA[j] = true, true
			pairs = append(pairs, renamePair{b: b, a: added[j]})
		}
	}

	var rd, ra []int
	for i := range dropped {
		if !usedD[i] {
			rd = append(rd, i)
		}
	}
	for j := range added {
		if !usedA[j] {
			ra = append(ra, j)
		}
	}
	if len(rd) > 0 && len(ra) > 0 && len(rd)*len(ra) <= renameMaxPairs {
		score := make([][]float64, len(rd))
		for x, i := range rd {
			score[x] = make([]float64, len(ra))
			for y, j := range ra {
				score[x][y] = similarity(dropped[i], added[j])
			}
		}
		bestForD := make([]int, len(rd))
		for x := range rd {
			best := -1
			for y := range ra {
				if best < 0 || score[x][y] > score[x][best] {
					best = y
				}
			}
			bestForD[x] = best
		}
		bestForA := make([]int, len(ra))
		for y := range ra {
			best := -1
			for x := range rd {
				if best < 0 || score[x][y] > score[best][y] {
					best = x
				}
			}
			bestForA[y] = best
		}
		for x, i := range rd {
			y := bestForD[x]
			if y < 0 || bestForA[y] != x || score[x][y] < renameThreshold {
				continue
			}
			j := ra[y]
			usedD[i], usedA[j] = true, true
			pairs = append(pairs, renamePair{b: dropped[i], a: added[j], heuristic: true, score: score[x][y]})
		}
	}

	var rest1, rest2 []*model.Table
	for i, t := range dropped {
		if !usedD[i] {
			rest1 = append(rest1, t)
		}
	}
	for j, t := range added {
		if !usedA[j] {
			rest2 = append(rest2, t)
		}
	}
	sort.Slice(pairs, func(i, j int) bool { return pairs[i].a.QualifiedName() < pairs[j].a.QualifiedName() })
	return pairs, rest1, rest2
}

func jaccard(a, b map[string]struct{}) float64 {
	if len(a) == 0 && len(b) == 0 {
		return 1
	}
	inter := 0
	for k := range a {
		if _, ok := b[k]; ok {
			inter++
		}
	}
	union := len(a) + len(b) - inter
	if union == 0 {
		return 1
	}
	return float64(inter) / float64(union)
}

func colSig(t *model.Table) map[string]struct{} {
	m := make(map[string]struct{}, len(t.Columns))
	for _, c := range t.Columns {
		m[c.Name+":"+parseType(c.Type).base] = struct{}{}
	}
	return m
}

func conSig(t *model.Table) map[string]struct{} {
	m := make(map[string]struct{}, len(t.Constraints))
	for _, c := range t.Constraints {
		def := strings.ReplaceAll(c.Definition, t.Name, "_")
		m[c.Type+":"+def] = struct{}{}
	}
	return m
}

func nameSim(a, b string) float64 {
	a, b = strings.ToLower(a), strings.ToLower(b)
	if a == b {
		return 1
	}
	la, lb := len(a), len(b)
	if la == 0 || lb == 0 {
		return 0
	}
	prev := make([]int, lb+1)
	cur := make([]int, lb+1)
	for j := 0; j <= lb; j++ {
		prev[j] = j
	}
	for i := 1; i <= la; i++ {
		cur[0] = i
		for j := 1; j <= lb; j++ {
			cost := 1
			if a[i-1] == b[j-1] {
				cost = 0
			}
			cur[j] = min(prev[j]+1, cur[j-1]+1, prev[j-1]+cost)
		}
		prev, cur = cur, prev
	}
	m := max(la, lb)
	return 1 - float64(prev[lb])/float64(m)
}

// similarity scores two tables in [0,1]: columns 0.6, constraints 0.2, name 0.2.
func similarity(b, a *model.Table) float64 {
	bc, ac := colSig(b), colSig(a)
	shared := 0
	for k := range bc {
		if _, ok := ac[k]; ok {
			shared++
		}
	}
	if shared < 2 || b.RelKind != a.RelKind {
		return 0
	}
	return 0.6*jaccard(bc, ac) + 0.2*jaccard(conSig(b), conSig(a)) + 0.2*nameSim(b.Name, a.Name)
}
