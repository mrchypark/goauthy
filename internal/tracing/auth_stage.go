package tracing

import (
	"context"
	"log/slog"
	"time"

	"go.opentelemetry.io/otel/trace"
)

const authStageTracerName = "goauthy/auth-stage"

const slowAuthStageThreshold = 250 * time.Millisecond

// authStageNames is the closed allowlist of stage names. Only these fixed
// literals may reach a span name so no caller-supplied value (URL, token,
// identity, peer, SQL) can leak into telemetry.
var authStageNames = map[string]struct{}{
	"credential_lookup":   {},
	"password_verify":     {},
	"subject_revalidate":  {},
	"interaction_consume": {},
	"session_rotate":      {},
	"oauth_issue":         {},
	"authorize_validate":  {},
	"authorize_session":   {},
	"policy_check":        {},
	"policy_allow":        {},
	"policy_account_lock": {},
	"policy_success":      {},
	"session_load":        {},
	"request_resolve":     {},
	"storage_execute":     {},
	"storage_submit":      {},
	"storage_status":      {},
	"storage_replay":      {},
}

// ObserveAuthStage records one auth pipeline stage as a child of the span
// carried by ctx. It logs slow allowlisted stages even without a recording span
// or OTLP export. It discards stage names outside the closed allowlist.
// Recorded spans carry no attributes and no error state; only timing and
// request correlation through the parent trace are exported.
func ObserveAuthStage(ctx context.Context, stage string, started time.Time) {
	if ctx == nil {
		return
	}
	if _, ok := authStageNames[stage]; !ok {
		return
	}
	ended := time.Now()
	logSlowAuthStage(slog.Default(), ctx, stage, ended.Sub(started))
	if !trace.SpanFromContext(ctx).IsRecording() {
		return
	}

	_, span := NewTracer(authStageTracerName).Start(ctx, stage,
		trace.WithSpanKind(trace.SpanKindInternal),
		trace.WithTimestamp(started),
	)
	span.End(trace.WithTimestamp(ended))
}

func logSlowAuthStage(logger *slog.Logger, ctx context.Context, stage string, duration time.Duration) {
	if _, ok := authStageNames[stage]; !ok || duration < slowAuthStageThreshold {
		return
	}
	if logger == nil {
		logger = slog.Default()
	}
	attributes := []slog.Attr{
		slog.String("stage", stage),
		slog.Duration("duration", duration),
	}
	if ctx != nil {
		spanContext := trace.SpanContextFromContext(ctx)
		if spanContext.IsValid() {
			attributes = append(attributes, slog.String("trace_id", spanContext.TraceID().String()))
		}
	}
	logger.LogAttrs(ctx, slog.LevelWarn, "slow auth stage", attributes...)
}
