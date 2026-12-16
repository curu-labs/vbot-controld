package agent

import (
	"context"
	"testing"

	"github.com/curu-labs/vbot-controld/telemetry"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/propagation"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
)

func TestInboxTraceparentAndAgentRunSpanLinks(t *testing.T) {
	exporter := tracetest.NewInMemoryExporter()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSyncer(exporter))
	defer func() { _ = tp.Shutdown(context.Background()) }()

	prevTP := otel.GetTracerProvider()
	prevProp := otel.GetTextMapPropagator()
	otel.SetTracerProvider(tp)
	otel.SetTextMapPropagator(propagation.NewCompositeTextMapPropagator(
		propagation.TraceContext{},
		propagation.Baggage{},
	))
	defer func() {
		otel.SetTracerProvider(prevTP)
		otel.SetTextMapPropagator(prevProp)
	}()

	h := newHarness(t, Config{},
		toolStep(call(ToolSend, `{"to":"user","text":"done"}`)),
		textStep(""),
	)

	// Producer request creates an inbound span and enqueues into agent_inbox.
	reqCtx, reqSpan := telemetry.Tracer("test.http").Start(context.Background(), "POST /api/v1/sessions/:id/turns")
	producerTraceID := reqSpan.SpanContext().TraceID()
	item, err := h.rt.Deliver(reqCtx, InboxItem{
		SessionID: h.sess.SessionID,
		Sender:    SenderUser,
		Text:      "ping",
	})
	reqSpan.End()
	if err != nil {
		t.Fatalf("Deliver failed: %v", err)
	}
	if item.Traceparent == "" {
		t.Fatal("expected Enqueue to persist W3C traceparent on InboxItem")
	}

	h.waitRuns(1)

	spans := exporter.GetSpans()
	var foundRunLink, foundStepLink bool
	for _, s := range spans {
		switch s.Name {
		case "agent.run":
			for _, l := range s.Links {
				if l.SpanContext.TraceID() == producerTraceID {
					foundRunLink = true
				}
			}
		case "agent.step":
			for _, l := range s.Links {
				if l.SpanContext.TraceID() == producerTraceID {
					foundStepLink = true
				}
			}
		}
	}
	if !foundRunLink {
		t.Fatalf("expected agent.run span to link producer trace %s", producerTraceID)
	}
	if !foundStepLink {
		t.Fatalf("expected agent.step span to link producer trace %s", producerTraceID)
	}
}
