// Copyright (c) 2024 All rights reserved

using System.Collections.Concurrent;
using Microsoft.Extensions.Logging;

namespace JenkinsAsService.Tests;

/// <summary>An <see cref="ILogger{T}"/> that keeps every formatted message, so a test can assert what was logged.</summary>
internal sealed class CapturingLogger<T> : ILogger<T>
{
    private readonly ConcurrentQueue<(LogLevel Level, string Message)> _entries = new();

    private readonly ConcurrentQueue<Exception> _exceptions = new();

    /// <summary>The lowest level that is on, like <c>Logging:Level</c>. Everything is by default.</summary>
    public LogLevel MinimumLevel { get; set; } = LogLevel.Trace;

    /// <summary>Every message with its level, in order.</summary>
    public IReadOnlyList<(LogLevel Level, string Message)> Entries => _entries.ToArray();

    public IReadOnlyList<string> Messages => _entries.Select(e => e.Message).ToArray();

    /// <summary>The exceptions logged with a message, in order.</summary>
    public IReadOnlyList<Exception> Exceptions => _exceptions.ToArray();

    public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;

    public bool IsEnabled(LogLevel logLevel) => logLevel >= MinimumLevel;

    public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception,
        Func<TState, Exception?, string> formatter)
    {
        if (!IsEnabled(logLevel))
        {
            return;
        }

        if (exception is not null)
        {
            _exceptions.Enqueue(exception);
        }

        _entries.Enqueue((logLevel, formatter(state, exception)));
    }
}
