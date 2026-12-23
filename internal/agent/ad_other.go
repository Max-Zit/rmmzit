//go:build !windows

package agent

import (
	"context"

	"github.com/max-zit/rmmzit/internal/proto"
)

// domainController: only Windows computers are asked.
func domainController() *bool { f := false; return &f }

func adRun(context.Context, proto.ADRequest) (*proto.ADResult, error) { return nil, errNotDC }
