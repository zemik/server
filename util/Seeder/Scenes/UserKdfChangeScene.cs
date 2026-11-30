using System.ComponentModel.DataAnnotations;
using Bit.Core.Entities;
using Bit.Core.Enums;
using Bit.Core.KeyManagement.Kdf;
using Bit.Core.Repositories;
using Bit.RustSDK;
using Bit.Seeder.Services;
using Microsoft.AspNetCore.Identity;

namespace Bit.Seeder.Scenes;

/// <summary>
/// Changes the master password KDF settings of an existing user, the way a client does through
/// <c>ChangeKdfCommand</c>: the same user key is re-wrapped under a master key derived with the new settings, and
/// the stored master password hash is replaced. Vault data stays readable.
/// </summary>
/// <remarks>
/// Use it after a client's first login to put the account back on weak settings (for example PBKDF2 below
/// 600,000 iterations), so the next unlock exercises the client's KDF upgrade. Like <c>ChangeKdfCommand</c>, the
/// security stamp is kept, so existing sessions stay valid; no push notification is sent, so the client picks up the
/// new settings on its next sync.
/// </remarks>
public class UserKdfChangeScene(
    IUserRepository userRepository,
    IPasswordHasher<User> passwordHasher,
    IManglerService manglerService) : IScene<UserKdfChangeScene.Request, UserKdfChangeScene.Result>
{
    /// <summary>The Rust SDK's PBKDF2 floor. Lower than the server minimum so weak legacy settings can be seeded.</summary>
    private const int MinPbkdf2Iterations = 5_000;

    public class Request
    {
        [Required]
        public required Guid UserId { get; set; }
        /// <summary>The user's current master password. The new master key is derived from it.</summary>
        [Required]
        public required string Password { get; set; }
        public KdfType Kdf { get; set; } = KdfType.PBKDF2_SHA256;
        [Required]
        public required int KdfIterations { get; set; }
        /// <summary>Argon2id memory in MiB. Required for Argon2id, must be null for PBKDF2.</summary>
        public int? KdfMemory { get; set; }
        /// <summary>Argon2id parallelism. Required for Argon2id, must be null for PBKDF2.</summary>
        public int? KdfParallelism { get; set; }
    }

    public class Result
    {
        public required Guid UserId { get; init; }
        public required string Kdf { get; init; }
        public required int KdfIterations { get; init; }
        public int? KdfMemory { get; init; }
        public int? KdfParallelism { get; init; }
        /// <summary>True when clients treat the new settings as too weak and offer or force a KDF upgrade.</summary>
        public required bool NeedsKdfUpdate { get; init; }
    }

    public async Task<SceneResult<Result>> SeedAsync(Request request)
    {
        ValidateKdf(request);

        var user = await userRepository.GetByIdAsync(request.UserId)
            ?? throw new InvalidOperationException($"User {request.UserId} not found.");

        if (!user.HasMasterPassword() || string.IsNullOrEmpty(user.Key))
        {
            throw new InvalidOperationException(
                $"User {request.UserId} has no master password, so it has no master password KDF to change.");
        }

        KdfChangeResult changed;
        try
        {
            changed = RustSdkService.ChangeUserKdf(
                request.Password,
                user.GetMasterPasswordSalt(),
                user.Key,
                new KdfSettings((int)user.Kdf, user.KdfIterations, user.KdfMemory, user.KdfParallelism),
                new KdfSettings((int)request.Kdf, request.KdfIterations, request.KdfMemory, request.KdfParallelism));
        }
        catch (RustSdkException)
        {
            throw new InvalidOperationException(
                $"Could not unwrap the user key of user {request.UserId}. Check that Password is the user's " +
                "current master password.");
        }

        var now = DateTime.UtcNow;
        user.Kdf = request.Kdf;
        user.KdfIterations = request.KdfIterations;
        user.KdfMemory = request.KdfMemory;
        user.KdfParallelism = request.KdfParallelism;
        user.Key = changed.EncryptedUserKey;
        user.MasterPassword = passwordHasher.HashPassword(user, changed.MasterPasswordHash);
        user.LastKdfChangeDate = now;
        user.RevisionDate = now;
        user.AccountRevisionDate = now;
        await userRepository.ReplaceAsync(user);

        return new SceneResult<Result>(
            result: new Result
            {
                UserId = user.Id,
                Kdf = user.Kdf.ToString(),
                KdfIterations = user.KdfIterations,
                KdfMemory = user.KdfMemory,
                KdfParallelism = user.KdfParallelism,
                NeedsKdfUpdate = user.NeedsKdfUpdate()
            },
            mangleMap: manglerService.GetMangleMap());
    }

    private static void ValidateKdf(Request request)
    {
        switch (request.Kdf)
        {
            case KdfType.PBKDF2_SHA256:
                if (request.KdfIterations < MinPbkdf2Iterations || request.KdfIterations > KdfConstants.PBKDF2_ITERATIONS.Max)
                {
                    throw new ArgumentOutOfRangeException(nameof(request.KdfIterations), request.KdfIterations,
                        $"PBKDF2 KdfIterations must be between {MinPbkdf2Iterations:N0} and {KdfConstants.PBKDF2_ITERATIONS.Max:N0}.");
                }

                if (request.KdfMemory is not null || request.KdfParallelism is not null)
                {
                    throw new ArgumentException("KdfMemory and KdfParallelism apply to Argon2id only.");
                }

                break;
            case KdfType.Argon2id:
                ThrowIfOutOfRange(request.KdfIterations, KdfConstants.ARGON2_ITERATIONS, nameof(request.KdfIterations));
                ThrowIfOutOfRange(request.KdfMemory, KdfConstants.ARGON2_MEMORY, nameof(request.KdfMemory));
                ThrowIfOutOfRange(request.KdfParallelism, KdfConstants.ARGON2_PARALLELISM, nameof(request.KdfParallelism));
                break;
            default:
                throw new ArgumentOutOfRangeException(nameof(request.Kdf), request.Kdf, "Unknown KDF type.");
        }
    }

    private static void ThrowIfOutOfRange(int? value, RangeConstant range, string name)
    {
        if (value is null || !range.InsideRange(value.Value))
        {
            throw new ArgumentOutOfRangeException(name, value,
                $"Argon2id {name} is required and must be between {range.Min} and {range.Max}.");
        }
    }
}
