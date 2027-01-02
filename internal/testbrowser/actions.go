package testbrowser

import (
	"context"

	"github.com/chromedp/cdproto/cdp"
	"github.com/chromedp/chromedp"
)

// Save stores the result of one step for assertions after a browser journey.
func Save[T any](dst *T, action chromedp.Action[T]) chromedp.Action[chromedp.Void] {
	return chromedp.Func(func(ctx context.Context, target *chromedp.Target) error {
		v, err := action(ctx, target)
		if err == nil {
			*dst = v
		}
		return err
	})
}

func Evaluate[T any](expression string, dst *T, opts ...chromedp.EvaluateOption) chromedp.Action[chromedp.Void] {
	return Save(dst, chromedp.Evaluate[T](expression, opts...))
}

func Attribute[S chromedp.Selectable](sel S, name string, dst *string) chromedp.Action[chromedp.Void] {
	return chromedp.Func(func(ctx context.Context, target *chromedp.Target) error {
		result, err := chromedp.AttributeValue(sel, name)(ctx, target)
		if err == nil {
			*dst = result.Value
		}
		return err
	})
}

func Command[P any](cmd cdp.Command[P, cdp.Empty], p P) chromedp.Action[chromedp.Void] {
	return chromedp.Func(func(ctx context.Context, t *chromedp.Target) error {
		_, err := cdp.Call(ctx, t, cmd, p)
		return err
	})
}
