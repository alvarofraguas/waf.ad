package frontdoor

import "container/list"

// recent is a table that holds at most max entries, in the order they were
// last put or touched. A new entry takes the place of the oldest when the
// table is full, so the table never refuses one and no entry is found by
// reading the whole table.
type recent[K comparable, V any] struct {
	max   int
	at    map[K]*list.Element
	order list.List
}

type recentEntry[K comparable, V any] struct {
	key K
	val V
}

func newRecent[K comparable, V any](max int) *recent[K, V] {
	return &recent[K, V]{max: max, at: map[K]*list.Element{}}
}

func (r *recent[K, V]) len() int { return len(r.at) }

// get returns the entry of key. The order is not changed.
func (r *recent[K, V]) get(key K) (val V, ok bool) {
	if e := r.at[key]; e != nil {
		return e.Value.(*recentEntry[K, V]).val, true
	}
	return val, false
}

// touch makes the entry of key the newest.
func (r *recent[K, V]) touch(key K) {
	if e := r.at[key]; e != nil {
		r.order.MoveToBack(e)
	}
}

// put adds the entry of key as the newest, or replaces it. It reports
// whether the oldest entry went to make room.
func (r *recent[K, V]) put(key K, val V) (evicted bool) {
	if e := r.at[key]; e != nil {
		e.Value.(*recentEntry[K, V]).val = val
		r.order.MoveToBack(e)
		return false
	}
	if len(r.at) >= r.max {
		if old := r.order.Front(); old != nil {
			delete(r.at, old.Value.(*recentEntry[K, V]).key)
			r.order.Remove(old)
			evicted = true
		}
	}
	r.at[key] = r.order.PushBack(&recentEntry[K, V]{key, val})
	return evicted
}

func (r *recent[K, V]) remove(key K) {
	if e := r.at[key]; e != nil {
		delete(r.at, key)
		r.order.Remove(e)
	}
}

// oldest returns the entry that was put or touched longest ago.
func (r *recent[K, V]) oldest() (key K, val V, ok bool) {
	e := r.order.Front()
	if e == nil {
		return key, val, false
	}
	it := e.Value.(*recentEntry[K, V])
	return it.key, it.val, true
}

// each calls fn for every entry, the oldest first.
func (r *recent[K, V]) each(fn func(key K, val V)) {
	for e := r.order.Front(); e != nil; e = e.Next() {
		it := e.Value.(*recentEntry[K, V])
		fn(it.key, it.val)
	}
}
