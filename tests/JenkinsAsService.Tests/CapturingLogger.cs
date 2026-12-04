// Copyright (c) 2024 All rights reserved

using System.Collections.Concurrent;
using Microsoft.Extensions.Logging;

namespace JenkinsAsService.Tests;

/// <summary>An <see cref="ILogger{T}"/> that keeps every formatted message, so a test can assert what was logged.</summary>
internal sealed class CapturingLogger<T> : ILogger<T>
{
    private readonly ConcurrentQueue<string> _messages = new();

    public IReadOnlyList<string> Messages => _messages.ToArray();

    public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;

    public bool IsEnabled(LogLevel logLevel) => true;

    public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception,
        Func<TState, Exception?, string> formatter) =>
        _messages.Enqueue(formatter(state, exception));
}
