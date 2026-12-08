//go:build !darwin && !linux && !windows

package app

import (
	"context"

	clientconfig "tungo/internal/config/client"
)

type DesktopSession struct{ WorkerExecutable string }

func (DesktopSession) Run(context.Context, clientconfig.Configuration, func(Snapshot)) error {
	return operationError("unsupported_platform", "Сетевая интеграция этой платформы ещё не реализована.")
}
