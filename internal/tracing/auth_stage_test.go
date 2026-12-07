package tracing

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"testing"
	"time"

	"go.opentelemetry.io/otel"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.opentelemetry.io/otel/trace"
)

func newStageRecorder(t *testing.T) *tracetest.SpanRecorder {
	t.Helper()
	recorder := tracetest.NewSpanRecorder()
	provider := sdktrace.NewTracerProvider(
		sdktrace.WithSampler(sdktrace.AlwaysSample()),
		sdktrace.WithSpanProcessor(recorder),
	)
	previous := otel.GetTracerProvider()
	otel.SetTracerProvider(provider)
	t.Cleanup(func() {
		otel.SetTracerProvider(previous)
		_ = provider.Shutdown(context.Background())
	})
	return recorder
}

func TestObserveAuthStageCorrelatesWithParentAndTimesPastStart(t *testing.T) {
	recorder := newStageRecorder(t)
	tracer := otel.Tracer("goauthy/test")

	parentCtx, parent := tracer.Start(t.Context(), "request")
	parentTrace := parent.SpanContext()
	start := time.Now().Add(-200 * time.Millisecond)

	ObserveAuthStage(parentCtx, "password_verify", start)
	parent.End()

	spans := recorder.Ended()
	if len(spans) != 2 {
		t.Fatalf("recorded %d spans, want 2", len(spans))
	}
	stage := spans[0]
	if stage.Name() != "password_verify" {
		t.Fatalf("stage name = %q, want %q", stage.Name(), "password_verify")
	}
	if got := stage.SpanContext().TraceID(); got != parentTrace.TraceID() {
		t.Fatalf("trace id = %s, want parent %s", got, parentTrace.TraceID())
	}
	if got := stage.Parent().SpanID(); got != parentTrace.SpanID() {
		t.Fatalf("parent span id = %s, want %s", got, parentTrace.SpanID())
	}
	if !stage.StartTime().Equal(start) {
		t.Fatalf("start time = %s, want %s", stage.StartTime(), start)
	}
	if !stage.EndTime().After(stage.StartTime()) {
		t.Fatalf("end time %s not after start %s", stage.EndTime(), stage.StartTime())
	}
	if elapsed := stage.EndTime().Sub(stage.StartTime()); elapsed < 200*time.Millisecond {
		t.Fatalf("stage duration = %s, want at least the 200ms window", elapsed)
	}
}

func TestObserveAuthStageDiscardsUnknownNameAndKeepsSpanEmpty(t *testing.T) {
	recorder := newStageRecorder(t)
	tracer := otel.Tracer("goauthy/test")

	parentCtx, parent := tracer.Start(t.Context(), "request")

	ObserveAuthStage(parentCtx, "token=secret-value", time.Now())
	ObserveAuthStage(parentCtx, "SELECT * FROM users", time.Now())
	ObserveAuthStage(parentCtx, "", time.Now())
	if got := len(recorder.Ended()); got != 0 {
		t.Fatalf("recorded %d spans for unknown stage names, want 0", got)
	}

	ObserveAuthStage(parentCtx, "session_load", time.Now())
	parent.End()

	spans := recorder.Ended()
	if len(spans) != 2 {
		t.Fatalf("recorded %d spans, want 2", len(spans))
	}
	stage := spans[0]
	if len(stage.Attributes()) != 0 {
		t.Fatalf("attributes = %v, want none", stage.Attributes())
	}
	if len(stage.Events()) != 0 {
		t.Fatalf("events = %v, want none", stage.Events())
	}
	if stage.Status().Code != 0 {
		t.Fatalf("status = %v, want unset", stage.Status())
	}
	if stage.SpanKind() != trace.SpanKindInternal {
		t.Fatalf("span kind = %v, want internal", stage.SpanKind())
	}
}

func TestObserveAuthStageWithoutRecordingParentRecordsNothing(t *testing.T) {
	recorder := newStageRecorder(t)

	ObserveAuthStage(t.Context(), "credential_lookup", time.Now())
	if got := len(recorder.Ended()); got != 0 {
		t.Fatalf("recorded %d spans without a parent span, want 0", got)
	}

	previous := otel.GetTracerProvider()
	otel.SetTracerProvider(trace.NewNoopTracerProvider())
	t.Cleanup(func() { otel.SetTracerProvider(previous) })

	noopCtx, noop := trace.NewNoopTracerProvider().Tracer("goauthy/test").Start(t.Context(), "request")
	ObserveAuthStage(noopCtx, "session_rotate", time.Now())
	noop.End()
	if got := len(recorder.Ended()); got != 0 {
		t.Fatalf("recorded %d spans with a non-recording parent, want 0", got)
	}
}

// The three storage recovery stages share the closed allowlist and the parent
// correlation of every other stage. They carry timing only: no attributes, no
// events, no status, no caller data.
func TestObserveStorageStageNamesRecordTimingOnlyUnderParent(t *testing.T) {
	recorder := newStageRecorder(t)
	tracer := otel.Tracer("goauthy/test")

	parentCtx, parent := tracer.Start(t.Context(), "request")
	parentTrace := parent.SpanContext()
	stageNames := []string{"storage_submit", "storage_status", "storage_replay"}
	startTimes := make(map[string]time.Time, len(stageNames))
	for _, name := range stageNames {
		start := time.Now()
		time.Sleep(25 * time.Millisecond)
		ObserveAuthStage(parentCtx, name, start)
		startTimes[name] = start
	}
	parent.End()

	spans := recorder.Ended()
	if len(spans) != len(stageNames)+1 {
		t.Fatalf("recorded %d spans, want %d", len(spans), len(stageNames)+1)
	}
	for _, stage := range spans[:len(stageNames)] {
		want, known := startTimes[stage.Name()]
		if !known {
			t.Fatalf("unexpected span %q", stage.Name())
		}
		if got := stage.SpanContext().TraceID(); got != parentTrace.TraceID() {
			t.Fatalf("span %q trace id = %s, want parent %s", stage.Name(), got, parentTrace.TraceID())
		}
		if got := stage.Parent().SpanID(); got != parentTrace.SpanID() {
			t.Fatalf("span %q parent span id = %s, want %s", stage.Name(), got, parentTrace.SpanID())
		}
		if !stage.StartTime().Equal(want) {
			t.Fatalf("span %q start time = %s, want %s", stage.Name(), stage.StartTime(), want)
		}
		if !stage.EndTime().After(stage.StartTime()) {
			t.Fatalf("span %q end time %s not after start %s", stage.Name(), stage.EndTime(), stage.StartTime())
		}
		if elapsed := stage.EndTime().Sub(stage.StartTime()); elapsed < 20*time.Millisecond {
			t.Fatalf("span %q duration = %s, want at least the 25ms window", stage.Name(), elapsed)
		}
		if len(stage.Attributes()) != 0 || len(stage.Events()) != 0 || stage.Status().Code != 0 {
			t.Fatalf("span %q must carry no attributes, events or status: %v %v %v", stage.Name(), stage.Attributes(), stage.Events(), stage.Status())
		}
		if stage.SpanKind() != trace.SpanKindInternal {
			t.Fatalf("span %q kind = %v, want internal", stage.Name(), stage.SpanKind())
		}
	}
}

// Adding these names must not widen the allowlist: near-miss names stay
// discarded, and the three new names stay a no-op without a recording parent.
func TestObserveStorageStageNamesDiscardUnknownAndStayNoopWithoutRecordingParent(t *testing.T) {
	recorder := newStageRecorder(t)
	tracer := otel.Tracer("goauthy/test")

	parentCtx, parent := tracer.Start(t.Context(), "request")
	for _, unknown := range []string{"storage", "storage_submit_v2", "storage_status_extra", "storage_replay_attempt"} {
		ObserveAuthStage(parentCtx, unknown, time.Now())
	}
	previous := otel.GetTracerProvider()
	otel.SetTracerProvider(trace.NewNoopTracerProvider())
	t.Cleanup(func() { otel.SetTracerProvider(previous) })

	noopCtx, noop := trace.NewNoopTracerProvider().Tracer("goauthy/test").Start(t.Context(), "request")
	for _, name := range []string{"storage_submit", "storage_status", "storage_replay"} {
		ObserveAuthStage(noopCtx, name, time.Now())
	}
	noop.End()
	parent.End()

	spans := recorder.Ended()
	if len(spans) != 1 || spans[0].Name() != "request" {
		t.Fatalf("recorded %d spans, want only the parent request span", len(spans))
	}
}

func TestLogSlowAuthStageUsesBoundedFieldsAndValidTraceID(t *testing.T) {
	var output bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&output, nil))
	traceID, err := trace.TraceIDFromHex("4bf92f3577b34da6a3ce929d0e0e4736")
	if err != nil {
		t.Fatal(err)
	}
	spanID, err := trace.SpanIDFromHex("00f067aa0ba902b7")
	if err != nil {
		t.Fatal(err)
	}
	ctx := trace.ContextWithSpanContext(t.Context(), trace.NewSpanContext(trace.SpanContextConfig{TraceID: traceID, SpanID: spanID}))

	for _, stage := range []string{"credential_lookup", "password_verify"} {
		output.Reset()
		logSlowAuthStage(logger, ctx, stage, 250*time.Millisecond)

		line := output.String()
		for _, want := range []string{
			`"msg":"slow auth stage"`,
			`"stage":"` + stage + `"`,
			`"duration":250000000`,
			`"trace_id":"4bf92f3577b34da6a3ce929d0e0e4736"`,
		} {
			if !strings.Contains(line, want) {
				t.Fatalf("stage %s: log missing %s: %s", stage, want, line)
			}
		}
		for _, forbidden := range []string{"username", "password=", "client_id", "SELECT", "error"} {
			if strings.Contains(line, forbidden) {
				t.Fatalf("stage %s: log leaked %q: %s", stage, forbidden, line)
			}
		}
	}
}

func TestLogSlowAuthStageSkipsBelowThresholdAndInvalidTraceID(t *testing.T) {
	var output bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&output, nil))
	logSlowAuthStage(logger, t.Context(), "credential_lookup", 250*time.Millisecond-time.Nanosecond)
	if got := output.String(); got != "" {
		t.Fatalf("log below threshold: %s", got)
	}

	logSlowAuthStage(logger, t.Context(), "credential_lookup", 250*time.Millisecond)
	if got := output.String(); strings.Contains(got, "trace_id") {
		t.Fatalf("invalid trace context logged a trace id: %s", got)
	}
	output.Reset()
	logSlowAuthStage(logger, t.Context(), "username=private", 250*time.Millisecond)
	if got := output.String(); got != "" {
		t.Fatalf("untrusted stage logged: %s", got)
	}
}
