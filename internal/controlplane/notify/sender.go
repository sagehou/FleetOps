package notify

import (
	"context"
	"time"

	"github.com/sagehou/FleetOps/internal/domain"
)

// OutboundMessage is the adapter-neutral push message.
//
// The service renders and stores the human-readable text; an adapter only transports it. Keeping
// priority and wire shape out of this type is what lets a second notifier be added without
// changing the pipeline or its tests.
type OutboundMessage struct {
	NotificationID string
	Title          string
	Message        string
	Severity       domain.Severity
}

// Delivery is one adapter result.
//
// Outcome must be one of the declared attempt outcomes. ErrorCode is a stable machine value and
// Err must already be safe to store: an adapter must never put the app token, a response body or
// any other secret into it.
type Delivery struct {
	Outcome    domain.NotificationAttemptOutcome
	StatusCode int
	ErrorCode  string
	Latency    time.Duration
	Err        error
}

// Sender delivers one notification.
//
// Send is called from the pipeline's delivery pass, never from event ingestion. Implementations
// must respect the context deadline and must classify a transient failure as retryable rather
// than blocking.
type Sender interface {
	Send(ctx context.Context, message OutboundMessage) Delivery
}
