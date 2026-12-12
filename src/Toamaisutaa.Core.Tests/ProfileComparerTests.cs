using Toamaisutaa.Abstractions;

namespace Toamaisutaa.Core.Tests;

public class ProfileComparerTests
{
    private static ToamaisutaaUser User() => new()
    {
        Id = Guid.CreateVersion7(),
        UserName = "pianonic",
        Email = "nic@example.com",
        DisplayName = "Niclas",
        PictureUrl = "https://example.com/avatar.png",
    };

    private static ExternalUserProfile Profile() => new()
    {
        Subject = "abc-123",
        UserName = "pianonic",
        Email = "nic@example.com",
        DisplayName = "Niclas",
        PictureUrl = "https://example.com/avatar.png",
    };

    [Test]
    public async Task IdenticalValuesAreNotAChange()
    {
        await Assert.That(ProfileComparer.HasChanges(User(), Profile())).IsFalse();
    }

    [Test]
    public async Task ADifferentDisplayNameIsAChange()
    {
        await Assert.That(ProfileComparer.HasChanges(User(), Profile() with { DisplayName = "Nic" })).IsTrue();
    }

    [Test]
    public async Task ADifferentEmailIsAChange()
    {
        await Assert.That(ProfileComparer.HasChanges(User(), Profile() with { Email = "other@example.com" })).IsTrue();
    }

    [Test]
    public async Task ADifferentPictureIsAChange()
    {
        await Assert.That(ProfileComparer.HasChanges(User(), Profile() with { PictureUrl = "https://example.com/new.png" })).IsTrue();
    }

    [Test]
    public async Task AClaimTheTokenLeftOutIsNotAChange()
    {
        var empty = new ExternalUserProfile { Subject = "abc-123" };

        await Assert.That(ProfileComparer.HasChanges(User(), empty)).IsFalse();
    }

    [Test]
    public async Task KeepStoredNeverWritesABlankOverAStoredValue()
    {
        var merged = ProfileComparer.KeepStored(User(), new ExternalUserProfile { Subject = "abc-123", Email = "  " });

        await Assert.That(merged.UserName).IsEqualTo("pianonic");
        await Assert.That(merged.Email).IsEqualTo("nic@example.com");
        await Assert.That(merged.DisplayName).IsEqualTo("Niclas");
        await Assert.That(merged.PictureUrl).IsEqualTo("https://example.com/avatar.png");
    }

    [Test]
    public async Task KeepStoredTakesWhatTheTokenSent()
    {
        var merged = ProfileComparer.KeepStored(User(), Profile() with { Email = "new@example.com", DisplayName = "Niclas E." });

        await Assert.That(merged.Email).IsEqualTo("new@example.com");
        await Assert.That(merged.DisplayName).IsEqualTo("Niclas E.");
    }

    [Test]
    public async Task AFallbackDisplayNameDoesNotReplaceARealOne()
    {
        // No name claim: the mapper fell back to the address.
        var onlyEmail = new ExternalUserProfile { Subject = "abc-123", Email = "nic@example.com", DisplayName = "nic@example.com" };

        await Assert.That(ProfileComparer.KeepStored(User(), onlyEmail).DisplayName).IsEqualTo("Niclas");
        await Assert.That(ProfileComparer.HasChanges(User(), onlyEmail)).IsFalse();
    }

    [Test]
    public async Task AFallbackDisplayNameStillReplacesAnOlderFallback()
    {
        var user = User();
        user.DisplayName = user.Email;
        var moved = new ExternalUserProfile { Subject = "abc-123", Email = "new@example.com", DisplayName = "new@example.com" };

        await Assert.That(ProfileComparer.KeepStored(user, moved).DisplayName).IsEqualTo("new@example.com");
    }

    [Test]
    public async Task AValueAppearingIsAChange()
    {
        var user = User();
        user.UserName = null;

        await Assert.That(ProfileComparer.HasChanges(user, Profile())).IsTrue();
    }

    [Test]
    public async Task BlankAndAbsentAreTheSameValue()
    {
        var user = User();
        user.PictureUrl = null;

        await Assert.That(ProfileComparer.HasChanges(user, Profile() with { PictureUrl = "  " })).IsFalse();
    }
}
