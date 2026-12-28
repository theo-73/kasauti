import { Component, type ErrorInfo, type ReactNode } from 'react';

interface State {
  error: string | null;
}

export class ErrorBoundary extends Component<{ children: ReactNode }, State> {
  state: State = { error: null };

  static getDerivedStateFromError(err: Error): State {
    return { error: err.message || 'Unexpected rendering error' };
  }

  componentDidCatch(_err: Error, _info: ErrorInfo) {
    // Error is displayed directly to the operator as plain text.
  }

  render() {
    if (this.state.error) {
      return (
        <div className="min-h-screen flex items-center justify-center p-6 bg-[var(--surface-canvas)] text-[var(--ink-primary)]">
          <div className="max-w-lg w-full rounded-xl border border-[var(--state-fail-border)] bg-[var(--state-fail-bg)] p-6 space-y-3">
            <h1 className="font-display text-xl text-[var(--state-fail-ink)]">Console Render Error</h1>
            <p className="text-sm font-mono-num break-words text-[var(--state-fail-ink)]">{this.state.error}</p>
            <button
              type="button"
              onClick={() => this.setState({ error: null })}
              className="touch-target rounded-lg px-4 text-sm font-semibold border border-[var(--border-strong)] bg-[var(--surface-panel)] text-[var(--ink-primary)]"
            >
              Retry View
            </button>
          </div>
        </div>
      );
    }
    return this.props.children;
  }
}
