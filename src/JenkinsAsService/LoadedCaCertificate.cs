// Copyright (c) 2024 All rights reserved

using System.Security.Cryptography.X509Certificates;

namespace JenkinsAsService;

/// <summary>
/// <c>Connection:CaCertificate</c>, already read and validated by <see cref="CaCertificateFile.Load"/> when the host
/// was built for the jar download's trust. Registered so the worker does not read and parse the same file a second
/// time at start. The certificate belongs to the jar download's handler for the life of the process: the worker
/// only reads its subject and expiry and must not dispose it.
/// </summary>
/// <param name="Path">The resolved path the certificate was read from.</param>
/// <param name="Certificate">The certificate (public part only).</param>
/// <param name="ExtraCertificates">True when the PEM held more than one certificate.</param>
public sealed record LoadedCaCertificate(string Path, X509Certificate2 Certificate, bool ExtraCertificates);
