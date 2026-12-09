package registry

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestListingSizeLimit(t *testing.T) {
	const body = `{"tags":["1"]}   `
	var pages atomic.Int32
	client, repo := fake(t, func(w http.ResponseWriter, _ *http.Request) {
		pages.Add(1)
		w.Header().Set("Link", `</v2/app/tags/list?last=again>; rel="next"`)
		_, _ = io.WriteString(w, body)
	}, Options{})
	client.listingLimit = 3 * len(body)
	got, err := client.ListTags(t.Context(), repo)
	if !errors.Is(err, ErrPageLimit) || len(got) != 0 || pages.Load() != 4 {
		t.Fatalf("tags=%v error=%v pages=%d; want no tags, ErrPageLimit, 4 pages", got, err, pages.Load())
	}
}

func TestListingSizeStopsRead(t *testing.T) {
	const body = `{"tags":["1"]}`
	var pages atomic.Int32
	client, repo := fake(t, func(w http.ResponseWriter, r *http.Request) {
		pages.Add(1)
		if r.URL.Query().Get("last") == "" {
			w.Header().Set("Link", `</v2/app/tags/list?last=again>; rel="next"`)
			_, _ = io.WriteString(w, body)
			return
		}
		_, _ = io.WriteString(w, "x")
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}, Options{Timeout: time.Second})
	client.listingLimit = len(body)
	got, err := client.ListTags(t.Context(), repo)
	if !errors.Is(err, ErrPageLimit) || len(got) != 0 || pages.Load() != 2 {
		t.Fatalf("tags=%v error=%v pages=%d; want no tags, ErrPageLimit, 2 pages", got, err, pages.Load())
	}
}

func TestListingWithinSizeLimit(t *testing.T) {
	const first, second = `{"tags":["1","2"]}`, `{"tags":["3"]}`
	for _, headroom := range []int{0, 1} {
		t.Run(fmt.Sprint(headroom), func(t *testing.T) {
			var pages atomic.Int32
			client, repo := fake(t, func(w http.ResponseWriter, r *http.Request) {
				pages.Add(1)
				if r.URL.Query().Get("last") == "" {
					w.Header().Set("Link", `</v2/app/tags/list?last=2>; rel="next"`)
					_, _ = io.WriteString(w, first)
					return
				}
				_, _ = io.WriteString(w, second)
			}, Options{})
			client.listingLimit = len(first) + len(second) + headroom
			got, err := client.ListTags(t.Context(), repo)
			if err != nil || !slices.Equal(got, []string{"1", "2", "3"}) || pages.Load() != 2 {
				t.Fatalf("tags=%v error=%v pages=%d", got, err, pages.Load())
			}
		})
	}
}

func TestTagCacheSizeLimit(t *testing.T) {
	var first, second, overflow atomic.Int32
	client, repo := fake(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v2/app/tags/list":
			first.Add(1)
			_, _ = io.WriteString(w, `{"tags":["ab","c"]}`)
		case "/v2/app/second/tags/list":
			second.Add(1)
			_, _ = io.WriteString(w, `{"tags":["defg"]}`)
		case "/v2/app/overflow/tags/list":
			overflow.Add(1)
			_, _ = io.WriteString(w, `{"tags":["x"]}`)
		default:
			t.Errorf("unexpected path %s", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}, Options{})
	client.cacheLimit = 7
	for range 2 {
		for _, tc := range []struct {
			suffix string
			want   []string
		}{
			{"", []string{"ab", "c"}},
			{"/second", []string{"defg"}},
			{"/overflow", []string{"x"}},
		} {
			got, err := client.ListTags(t.Context(), repo+tc.suffix)
			if err != nil || !slices.Equal(got, tc.want) {
				t.Fatalf("repository=%s tags=%v error=%v", tc.suffix, got, err)
			}
		}
	}
	if first.Load() != 1 || second.Load() != 1 || overflow.Load() != 2 {
		t.Fatalf("requests: first=%d second=%d overflow=%d; want 1, 1, 2", first.Load(), second.Load(), overflow.Load())
	}
	if client.cachedTagBytes != client.cacheLimit {
		t.Fatalf("cached tag bytes=%d; want %d", client.cachedTagBytes, client.cacheLimit)
	}
}

func TestUncachedTagListingShared(t *testing.T) {
	var calls atomic.Int32
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	unblock := func() { once.Do(func() { close(release) }) }
	client, repo := fake(t, func(w http.ResponseWriter, _ *http.Request) {
		if calls.Add(1) == 1 {
			close(entered)
		}
		<-release
		tags(w)
	}, Options{})
	t.Cleanup(unblock)
	client.cacheLimit = 1
	var wg sync.WaitGroup
	list := func() {
		defer wg.Done()
		got, err := client.ListTags(t.Context(), repo)
		if err != nil || !slices.Equal(got, []string{"1", "2"}) {
			t.Errorf("tags=%v error=%v", got, err)
		}
	}
	wg.Add(2)
	go list()
	<-entered
	go list()
	deadline := time.Now().Add(time.Second)
	for {
		client.mu.Lock()
		e := client.cache["tags:"+repo]
		joined := e != nil && e.waiters == 2
		client.mu.Unlock()
		if joined {
			break
		}
		if time.Now().After(deadline) {
			unblock()
			wg.Wait()
			t.Fatal("second caller did not join the in-flight request")
		}
		time.Sleep(time.Millisecond)
	}
	unblock()
	wg.Wait()
	if calls.Load() != 1 {
		t.Fatalf("concurrent requests=%d; want 1", calls.Load())
	}
	got, err := client.ListTags(t.Context(), repo)
	if err != nil || !slices.Equal(got, []string{"1", "2"}) || calls.Load() != 2 {
		t.Fatalf("later tags=%v error=%v requests=%d; want another fetch", got, err, calls.Load())
	}
}
