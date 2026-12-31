'use client';

import * as Sentry from '@sentry/nextjs';
import { Component, type ReactNode, type ErrorInfo } from 'react';

interface Props {
  children: ReactNode;
}

interface State {
  hasError: boolean;
  error: Error | null;
}

export default class ErrorBoundary extends Component<Props, State> {
  constructor(props: Props) {
    super(props);
    this.state = { hasError: false, error: null };
  }

  static getDerivedStateFromError(error: Error): State {
    return { hasError: true, error };
  }

  componentDidCatch(error: Error, info: ErrorInfo) {
    Sentry.captureException(error, { extra: { componentStack: info.componentStack } });
  }

  render() {
    if (this.state.hasError) {
      return (
        <div className="min-h-screen bg-white text-black font-mono flex flex-col items-center justify-center p-8">
          <div className="max-w-md text-center">
            <div className="text-[10px] font-bold text-red-600 mb-4 uppercase tracking-widest">CRITICAL ERROR</div>
            <h1 className="text-3xl font-bold tracking-tighter uppercase italic mb-6">Something went wrong</h1>
            <div className="bg-gray-50 border border-gray-200 p-4 mb-8 text-left">
              <div className="text-[10px] text-gray-400 uppercase mb-2">Error Details</div>
              <pre className="text-xs text-red-700 whitespace-pre-wrap break-all">
                {this.state.error?.message || 'Unknown error'}
              </pre>
            </div>
            <div className="flex gap-4 justify-center">
              <button
                onClick={() => window.location.reload()}
                className="px-6 py-3 bg-black text-white text-[10px] font-bold uppercase tracking-widest hover:bg-gray-800 transition-colors"
              >
                Reload Page
              </button>
              <button
                onClick={() => { this.setState({ hasError: false, error: null }); }}
                className="px-6 py-3 border border-black text-black text-[10px] font-bold uppercase tracking-widest hover:bg-gray-100 transition-colors"
              >
                Try Again
              </button>
            </div>
          </div>
        </div>
      );
    }
    return this.props.children;
  }
}
