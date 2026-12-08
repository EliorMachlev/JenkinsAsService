// Copyright (c) 2024 All rights reserved

using System.ComponentModel;
using System.Runtime.InteropServices;

namespace JenkinsAsService;

/// <summary>
/// Sends CTRL+C to a console process: the one stop request a JVM on Windows treats as SIGINT, running its
/// shutdown hooks and exiting. Nothing gentler exists - <c>java.exe</c> has no window to receive WM_CLOSE,
/// closing its stdin means nothing to the agent, CTRL+BREAK only prints a thread dump, and
/// <c>TerminateProcess</c> (what <c>Process.Kill</c> is) runs no hooks at all.
/// <para>
/// A console control event can only be generated from inside the target's console, so this process detaches
/// from its own (a service has none), attaches to the agent's, generates the event and detaches again. The
/// agent was started with <c>CreateNoWindow</c> (CREATE_NO_WINDOW), which gives it a hidden console of its own,
/// shared with nothing else - measured: the console's process list is the sender, the child and any grandchild
/// that child started without the flag.
/// </para>
/// <para>
/// The event also reaches the sender while it is attached, and is delivered asynchronously. A handler
/// registered with <c>SetConsoleCtrlHandler</c> does <b>not</b> protect it - measured on Windows 11 26200: the
/// handler is never called and the process ends with STATUS_CONTROL_C_EXIT. What does is the per-process
/// "ignore CTRL+C" flag (<c>SetConsoleCtrlHandler(NULL, TRUE)</c>) set after attaching. It stays set, since the
/// delivery may land after this method returns and the process is stopping anyway. The flag is inherited by
/// child processes, so <see cref="StartChild{T}"/> clears it for the instant of each CreateProcess: an agent that
/// inherited "ignore" would silently drop the stop signal and every stop would wait out the full timeout. The
/// same clearing covers a service started in a new process group, which begins with the flag set.
/// </para>
/// <para>
/// What it does NOT reach: the processes the agent started. The JDK launches child processes with
/// CREATE_NO_WINDOW, so each build process has a hidden console of its own and never sees this event. It
/// stops the agent; the caller then waits for whatever the agent left running (see <see cref="AgentJobObject"/>).
/// </para>
/// </summary>
internal static class ConsoleCtrlSignal
{
    private const uint CtrlCEvent = 0;

    // Console attachment and the ignore flag are process-wide state: a stop and a start racing would undo each
    // other's.
    private static readonly Lock Gate = new();

    // Set once this process has signalled anything: from then on it ignores CTRL+C, apart from the instant of
    // each CreateProcess.
    private static bool _ignoring;

    /// <summary>
    /// Runs <paramref name="start"/> (the CreateProcess of an agent) with this process processing CTRL+C, so the
    /// child inherits "process CTRL+C" rather than "ignore it", then restores the ignore flag if it was ours.
    /// </summary>
    internal static T StartChild<T>(Func<T> start)
    {
        if (!OperatingSystem.IsWindows())
        {
            return start();
        }

        lock (Gate)
        {
            NativeMethods.SetConsoleCtrlHandler(IntPtr.Zero, add: false);
            try
            {
                return start();
            }
            finally
            {
                if (_ignoring)
                {
                    NativeMethods.SetConsoleCtrlHandler(IntPtr.Zero, add: true);
                }
            }
        }
    }

    /// <summary>
    /// Sends CTRL+C to the console of process <paramref name="processId"/>. False with
    /// <paramref name="failure"/> set (the failing call and the system's reason) when it could not be sent.
    /// </summary>
    internal static bool TrySendCtrlC(int processId, out string? failure)
    {
        failure = null;
        if (!OperatingSystem.IsWindows())
        {
            failure = "console control events are Windows-only";
            return false;
        }

        lock (Gate)
        {
            // Fails harmlessly when there is no console to leave, which is the normal case for a service.
            NativeMethods.FreeConsole();

            if (!NativeMethods.AttachConsole((uint)processId))
            {
                failure = Describe("AttachConsole");
                return false;
            }

            try
            {
                if (!NativeMethods.SetConsoleCtrlHandler(IntPtr.Zero, add: true))
                {
                    // Generating the event now would end this process too.
                    failure = Describe("SetConsoleCtrlHandler");
                    return false;
                }

                _ignoring = true;

                if (!NativeMethods.GenerateConsoleCtrlEvent(CtrlCEvent, 0))
                {
                    failure = Describe("GenerateConsoleCtrlEvent");
                    return false;
                }

                return true;
            }
            finally
            {
                NativeMethods.FreeConsole();
            }
        }
    }

    private static string Describe(string call) =>
        $"{call} failed: {new Win32Exception(Marshal.GetLastWin32Error()).Message}";

    private static class NativeMethods
    {
        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool FreeConsole();

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool AttachConsole(uint processId);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool GenerateConsoleCtrlEvent(uint ctrlEvent, uint processGroupId);

        // The NULL-handler form: add = true makes this process ignore CTRL+C, false makes it process it again.
        // Inherited by the processes it starts.
        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool SetConsoleCtrlHandler(IntPtr handler, [MarshalAs(UnmanagedType.Bool)] bool add);
    }
}
