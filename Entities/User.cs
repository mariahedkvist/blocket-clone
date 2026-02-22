using System.ComponentModel.DataAnnotations;

namespace blocket_clone.Entities;

public class User
{
    public Guid Id { get; set; }
    [MaxLength(255)]
    public string Email { get; set; } = string.Empty;
    [MaxLength(255)]
    public string PasswordHash { get; set; } = string.Empty;
    public DateTime CreatedAt { get; set; }
    [MaxLength(255)]
    public string? RefreshToken { get; set; }
    public DateTime? RefreshTokenExpires { get; set; }
}