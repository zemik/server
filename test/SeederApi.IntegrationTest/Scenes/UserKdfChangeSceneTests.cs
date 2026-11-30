using System.Net;
using Bit.Core.Entities;
using Bit.Core.Enums;
using Bit.Core.KeyManagement.Kdf;
using Bit.RustSDK;
using Bit.Seeder.Models;
using Bit.Seeder.Scenes;
using Duende.IdentityModel.Client;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Xunit;

namespace Bit.SeederApi.IntegrationTest.Scenes;

public class UserKdfChangeSceneTests : IClassFixture<InPlaySeederApiApplicationFactory>, IAsyncLifetime
{
    private const string Password = "asdfasdfasdf";

    private readonly HttpClient _client;
    private readonly InPlaySeederApiApplicationFactory _factory;
    private readonly string _playId = Guid.NewGuid().ToString();

    public UserKdfChangeSceneTests(InPlaySeederApiApplicationFactory factory)
    {
        _factory = factory;
        _client = _factory.CreateClient();
        _client.SetBasicAuthentication(_factory.Username, _factory.Password);
    }

    public Task InitializeAsync() => Task.CompletedTask;

    public async Task DisposeAsync()
    {
        var deleteResponse = await _client.DeleteAsync($"/seed/{_playId}");
        deleteResponse.EnsureSuccessStatusCode();
        _client.Dispose();
    }

    [Fact]
    public async Task SeedAsync_Pbkdf2Iterations_StoresNewKdfAndMasterPasswordHash()
    {
        var seeded = await _client.SeedUserAsync(_playId);
        var before = await GetUserAsync(seeded.UserId);

        var result = await _client.PostSceneAsync(_playId, nameof(UserKdfChangeScene), new UserKdfChangeScene.Request
        {
            UserId = seeded.UserId,
            Password = Password,
            KdfIterations = KdfConstants.PBKDF2_ITERATIONS.Default
        });

        Assert.Equal(nameof(KdfType.PBKDF2_SHA256), result.GetProperty("kdf").GetString());
        Assert.Equal(KdfConstants.PBKDF2_ITERATIONS.Default, result.GetProperty("kdfIterations").GetInt32());
        Assert.False(result.GetProperty("needsKdfUpdate").GetBoolean());

        var after = await GetUserAsync(seeded.UserId);
        Assert.Equal(KdfType.PBKDF2_SHA256, after.Kdf);
        Assert.Equal(KdfConstants.PBKDF2_ITERATIONS.Default, after.KdfIterations);
        Assert.NotEqual(before.Key, after.Key);
        Assert.NotNull(after.LastKdfChangeDate);
        // ChangeKdfCommand keeps the stamp, so sessions survive the change.
        Assert.Equal(before.SecurityStamp, after.SecurityStamp);
        AssertMasterPasswordHashMatches(after, KdfConstants.PBKDF2_ITERATIONS.Default);
    }

    [Fact]
    public async Task SeedAsync_Argon2idThenWeakPbkdf2_RewrapsUserKeyEachTime()
    {
        var seeded = await _client.SeedUserAsync(_playId);

        var argon = await _client.PostSceneAsync(_playId, nameof(UserKdfChangeScene), new UserKdfChangeScene.Request
        {
            UserId = seeded.UserId,
            Password = Password,
            Kdf = KdfType.Argon2id,
            KdfIterations = 3,
            KdfMemory = 64,
            KdfParallelism = 4
        });
        Assert.Equal(nameof(KdfType.Argon2id), argon.GetProperty("kdf").GetString());

        var stored = await GetUserAsync(seeded.UserId);
        Assert.Equal(KdfType.Argon2id, stored.Kdf);
        Assert.Equal(3, stored.KdfIterations);
        Assert.Equal(64, stored.KdfMemory);
        Assert.Equal(4, stored.KdfParallelism);

        // The second change only succeeds if the Argon2id-wrapped key unwraps with the password.
        var weak = await _client.PostSceneAsync(_playId, nameof(UserKdfChangeScene), new UserKdfChangeScene.Request
        {
            UserId = seeded.UserId,
            Password = Password,
            KdfIterations = UserSeed.DefaultKdfIterations
        });
        Assert.True(weak.GetProperty("needsKdfUpdate").GetBoolean());

        var after = await GetUserAsync(seeded.UserId);
        Assert.Equal(KdfType.PBKDF2_SHA256, after.Kdf);
        Assert.Null(after.KdfMemory);
        Assert.Null(after.KdfParallelism);
        AssertMasterPasswordHashMatches(after, UserSeed.DefaultKdfIterations);
    }

    [Fact]
    public async Task SeedAsync_WrongPassword_ReturnsBadRequestAndLeavesUserUnchanged()
    {
        var seeded = await _client.SeedUserAsync(_playId);
        var before = await GetUserAsync(seeded.UserId);

        var response = await _client.PostSceneRequestAsync(_playId, nameof(UserKdfChangeScene), new UserKdfChangeScene.Request
        {
            UserId = seeded.UserId,
            Password = "not-the-password",
            KdfIterations = KdfConstants.PBKDF2_ITERATIONS.Default
        });

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        var after = await GetUserAsync(seeded.UserId);
        Assert.Equal(before.Key, after.Key);
        Assert.Equal(before.MasterPassword, after.MasterPassword);
        Assert.Equal(before.KdfIterations, after.KdfIterations);
    }

    [Fact]
    public async Task SeedAsync_UnknownUser_ReturnsBadRequest()
    {
        var response = await _client.PostSceneRequestAsync(_playId, nameof(UserKdfChangeScene), new UserKdfChangeScene.Request
        {
            UserId = Guid.NewGuid(),
            Password = Password,
            KdfIterations = KdfConstants.PBKDF2_ITERATIONS.Default
        });

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    public static TheoryData<UserKdfChangeScene.Request> InvalidKdfRequests => new()
    {
        Request(KdfType.PBKDF2_SHA256, 4_999),
        Request(KdfType.PBKDF2_SHA256, KdfConstants.PBKDF2_ITERATIONS.Max + 1),
        Request(KdfType.PBKDF2_SHA256, 600_000, memory: 64),
        Request(KdfType.Argon2id, 3, memory: null, parallelism: 4),
        Request(KdfType.Argon2id, 3, memory: 64, parallelism: null),
        Request(KdfType.Argon2id, 1, memory: 64, parallelism: 4),
        Request(KdfType.Argon2id, 3, memory: 14, parallelism: 4),
    };

    [Theory]
    [MemberData(nameof(InvalidKdfRequests))]
    public async Task SeedAsync_InvalidKdfSettings_ReturnsBadRequestAndLeavesUserUnchanged(
        UserKdfChangeScene.Request request)
    {
        var seeded = await _client.SeedUserAsync(_playId);
        var before = await GetUserAsync(seeded.UserId);
        request.UserId = seeded.UserId;

        var response = await _client.PostSceneRequestAsync(_playId, nameof(UserKdfChangeScene), request);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        var after = await GetUserAsync(seeded.UserId);
        Assert.Equal(before.Key, after.Key);
        Assert.Equal(before.Kdf, after.Kdf);
        Assert.Equal(before.KdfIterations, after.KdfIterations);
    }

    private static UserKdfChangeScene.Request Request(
        KdfType kdf, int iterations, int? memory = null, int? parallelism = null) => new()
        {
            UserId = Guid.Empty,
            Password = Password,
            Kdf = kdf,
            KdfIterations = iterations,
            KdfMemory = memory,
            KdfParallelism = parallelism
        };

    private async Task<User> GetUserAsync(Guid userId) =>
        await _factory.QueryAsync(db => db.Users.AsNoTracking().SingleAsync(u => u.Id == userId));

    private void AssertMasterPasswordHashMatches(User user, int pbkdf2Iterations)
    {
        // GenerateUserKeys derives the master password hash the same way a client does at login.
        var expectedHash = RustSdkService.GenerateUserKeys(user.Email, Password, pbkdf2Iterations).MasterPasswordHash;
        using var scope = _factory.Services.CreateScope();
        var passwordHasher = scope.ServiceProvider.GetRequiredService<IPasswordHasher<User>>();
        Assert.NotEqual(PasswordVerificationResult.Failed,
            passwordHasher.VerifyHashedPassword(user, user.MasterPassword!, expectedHash));
    }
}
