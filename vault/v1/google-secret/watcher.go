package gsm

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	pubsub "cloud.google.com/go/pubsub/v2"
	"github.com/maulana-12/secret-plugable-adaptor/secret"
)

const (
	attrEventType = "eventType"
	attrSecretID  = "secretId"
	attrVersionID = "versionId"

	eventVersionAdded = "SECRET_VERSION_ADD"

	watchBufferSize = 16

	watchRetryInitial = 100 * time.Millisecond
	watchRetryMax     = 30 * time.Second
	watchHealthyRun   = 30 * time.Second
)

// NotificationReceiver abstracts receiving Pub/Sub messages for a
// subscription. It is injectable so tests can drive notifications without
// GCP credentials. The subscription argument is the short subscription ID;
// handle is safe for concurrent use.
type NotificationReceiver interface {
	Receive(ctx context.Context, subscription string, handle func(ctx context.Context, attrs map[string]string, data []byte)) error
}

// pubsubReceiver adapts *pubsub.Client (v2) to NotificationReceiver.
type pubsubReceiver struct {
	client *pubsub.Client
}

func (r *pubsubReceiver) Receive(ctx context.Context, subscription string, handle func(context.Context, map[string]string, []byte)) error {
	return r.client.Subscriber(subscription).Receive(ctx, func(mctx context.Context, m *pubsub.Message) {
		attrs := make(map[string]string, len(m.Attributes))
		for k, v := range m.Attributes {
			attrs[k] = v
		}
		data := append([]byte(nil), m.Data...)
		handle(mctx, attrs, data)
		m.Ack()
	})
}

// parseSubscription resolves a short subscription ID or a full resource name
// into the owning project and the short subscription ID.
func parseSubscription(subscription, defaultProject string) (project, id string, err error) {
	if subscription == "" {
		return "", "", fmt.Errorf("%w: empty subscription", ErrInvalidSubscription)
	}
	if strings.ContainsAny(subscription, "\x00\r\n") {
		return "", "", fmt.Errorf("%w: %q", ErrInvalidSubscription, subscription)
	}
	if strings.Contains(subscription, "/") {
		parts := strings.Split(subscription, "/")
		if len(parts) != 4 || parts[0] != "projects" || parts[2] != "subscriptions" || parts[1] == "" || parts[3] == "" {
			return "", "", fmt.Errorf("%w: %q", ErrInvalidSubscription, subscription)
		}
		return parts[1], parts[3], nil
	}
	return defaultProject, subscription, nil
}

// refWatcher is one Watch subscription for a single ref.
type refWatcher struct {
	ref    secret.Ref
	key    string // GSM secret ID
	events chan secret.Event
	last   string // last observed version; guarded by watchState.mu
	done   chan struct{}
}

// watchState owns the shared Pub/Sub receive loop and its fans-out table.
// A Pub/Sub subscription must only have one active Receive per client, so one
// Receive loop is shared by every active Watch call and messages are fanned
// out to watchers whose secret ID matches.
type watchState struct {
	mu       sync.Mutex
	watchers map[string]map[*refWatcher]struct{}
	cancel   context.CancelFunc
	done     chan struct{}
}

func newWatchState() *watchState {
	return &watchState{watchers: make(map[string]map[*refWatcher]struct{})}
}

// Watch implements secret.Watcher. It streams metadata-only rotation events
// for ref (Secret Manager Pub/Sub event type SECRET_VERSION_ADD) until stop is
// called or ctx is cancelled.
//
// Each active Watch call shares a single Pub/Sub receive loop for the
// configured subscription. Notifications for other secrets and other event
// types are ignored. When Config.Subscription is empty Watch returns a valid
// idle channel that emits nothing until stopped or ctx is cancelled; the Hub
// can then use Versioner polling instead.
func (a *Adaptor) Watch(ctx context.Context, ref secret.Ref) (<-chan secret.Event, func() error, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	if err := validateRef(ref); err != nil {
		return nil, nil, err
	}
	key, err := SecretID(ref.Key)
	if err != nil {
		return nil, nil, err
	}

	// Best effort: seed the known version so the first event can report the
	// previous version. A missing secret is fine; the first event then has
	// OldVersion "".
	var last string
	if v, verr := a.Version(ctx, ref); verr == nil {
		last = v
	}

	w := &refWatcher{
		ref:    ref,
		key:    key,
		events: make(chan secret.Event, watchBufferSize),
		last:   last,
		done:   make(chan struct{}),
	}

	a.watch.mu.Lock()
	set := a.watch.watchers[key]
	if set == nil {
		set = make(map[*refWatcher]struct{})
		a.watch.watchers[key] = set
	}
	set[w] = struct{}{}
	if a.watch.cancel == nil {
		receiveCtx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		a.watch.cancel = cancel
		a.watch.done = done
		go func() {
			defer close(done)
			a.receiveLoop(receiveCtx)
		}()
	}
	a.watch.mu.Unlock()

	var once sync.Once
	stop := func() error {
		once.Do(func() { a.stopWatcher(w) })
		return nil
	}
	if ctx.Done() != nil {
		go func() {
			select {
			case <-ctx.Done():
				_ = stop()
			case <-w.done:
			}
		}()
	}
	return w.events, stop, nil
}

func (a *Adaptor) stopWatcher(w *refWatcher) {
	var cancel context.CancelFunc
	var done chan struct{}

	a.watch.mu.Lock()
	if set := a.watch.watchers[w.key]; set != nil {
		if _, ok := set[w]; ok {
			delete(set, w)
			if len(set) == 0 {
				delete(a.watch.watchers, w.key)
			}
			close(w.events)
			close(w.done)
		}
	}
	if len(a.watch.watchers) == 0 && a.watch.cancel != nil {
		cancel = a.watch.cancel
		done = a.watch.done
		a.watch.cancel = nil
		a.watch.done = nil
	}
	a.watch.mu.Unlock()

	if cancel != nil {
		cancel()
		<-done
	}
}

// receiveLoop owns the shared subscription receive loop. A returned Receive
// error is not terminal: while any Watch is still active the loop retries
// with capped exponential backoff. This prevents a transient Pub/Sub failure
// from silently disabling notifications for every existing and future watcher.
func (a *Adaptor) receiveLoop(ctx context.Context) {
	if a.receiver == nil || a.subscription == "" {
		<-ctx.Done()
		return
	}

	backoff := watchRetryInitial
	for {
		started := time.Now()
		err := a.receiver.Receive(ctx, a.subscription, a.dispatch)
		if ctx.Err() != nil {
			return
		}
		if time.Since(started) >= watchHealthyRun {
			backoff = watchRetryInitial
		}
		if err != nil && a.onWatchError != nil {
			a.onWatchError(err)
		}
		timer := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			return
		case <-timer.C:
		}
		if backoff < watchRetryMax {
			backoff *= 2
			if backoff > watchRetryMax {
				backoff = watchRetryMax
			}
		}
	}
}

// dispatch converts a Secret Manager Pub/Sub message into metadata-only
// events for matching watchers. Secret values are never present in these
// notifications and message data is ignored.
func (a *Adaptor) dispatch(_ context.Context, attrs map[string]string, _ []byte) {
	if attrs == nil || attrs[attrEventType] != eventVersionAdded {
		return
	}
	secretResource := attrs[attrSecretID]
	project, secretID, ok := parseSecretResource(secretResource)
	if !ok || project != a.projectID {
		return
	}
	versionResource := attrs[attrVersionID]
	prefix := secretResource + "/versions/"
	if !strings.HasPrefix(versionResource, prefix) {
		return
	}
	newVersion := strings.TrimPrefix(versionResource, prefix)
	if newVersion == "" || strings.Contains(newVersion, "/") {
		return
	}

	a.watch.mu.Lock()
	defer a.watch.mu.Unlock()
	for w := range a.watch.watchers[secretID] {
		oldVersion := w.last
		w.last = newVersion
		ev := secret.Event{
			Ref:        w.ref,
			OldVersion: oldVersion,
			NewVersion: newVersion,
			Reason:     secret.EventNotify,
		}
		// Never block the Pub/Sub receive loop on a slow subscriber. Dropped
		// metadata events are covered by Versioner polling.
		select {
		case w.events <- ev:
		default:
		}
	}
}

func parseSecretResource(name string) (project, id string, ok bool) {
	parts := strings.Split(name, "/")
	if len(parts) != 4 || parts[0] != "projects" || parts[2] != "secrets" || parts[1] == "" || parts[3] == "" {
		return "", "", false
	}
	return parts[1], parts[3], true
}
