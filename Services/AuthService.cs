using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using blocket_clone.Data;
using blocket_clone.Entities;
using Microsoft.EntityFrameworkCore;
using Microsoft.IdentityModel.Tokens;

namespace blocket_clone.Services;

public class AuthException(string message) : Exception(message);
public class InvalidCredentialsException() : AuthException("Invalid credentials");
public class EmailAlreadyExistsException() : AuthException("Email already exists");

public class AuthService(AppDbContext context, IConfiguration configuration, ILogger<AuthService> logger)
{
    public async Task<(string accessToken, string refreshToken)> Register(string email, string password)
    {
        email = email.Trim().ToLowerInvariant();
        if (await context.Users.FirstOrDefaultAsync(u => u.Email == email) != null)
        {
            logger.LogInformation("Register failed: Email already exists: {Email}", email);
            throw new EmailAlreadyExistsException();
        }
        
        var user = new User
        {
            Id = Guid.NewGuid(),
            Email = email,
            PasswordHash = BCrypt.Net.BCrypt.HashPassword(password),
            CreatedAt = DateTime.UtcNow
        };
        
        context.Users.Add(user);
        await context.SaveChangesAsync();
        
        return await IssueTokens(user);
    }
    
    private async Task<(string accessToken, string refreshToken)> IssueTokens(User user)
    {
        var accessToken = GenerateJwt(user);

        var refreshToken = GenerateRefreshToken();
        user.RefreshToken = refreshToken;
        user.RefreshTokenExpires = DateTime.UtcNow.AddDays(1);

        await context.SaveChangesAsync();

        return (accessToken, refreshToken);
    }
    
    private static string GenerateRefreshToken()
    {
        return Convert.ToBase64String(RandomNumberGenerator.GetBytes(64));
    }

    private string GenerateJwt(User user)
    {
        var jwtSettings = configuration.GetSection("Jwt");
        var key = Encoding.UTF8.GetBytes(jwtSettings["Key"]!);

        var claims = new[]
        {
            new Claim(JwtRegisteredClaimNames.Email, user.Email)
        };

        var creds = new SigningCredentials(
            new SymmetricSecurityKey(key),
            SecurityAlgorithms.HmacSha256);

        var token = new JwtSecurityToken(
            issuer: jwtSettings["Issuer"],
            audience: jwtSettings["Audience"],
            claims: claims,
            expires: DateTime.UtcNow.AddMinutes(15),
            signingCredentials: creds);

        return new JwtSecurityTokenHandler().WriteToken(token);
    }

    public async Task<(string accessToken, string refreshToken)> Authenticate(string email, string password)
    {
        email = email.Trim().ToLowerInvariant();
        var user = await context.Users.FirstOrDefaultAsync(u => u.Email == email);
        if (user == null || !BCrypt.Net.BCrypt.Verify(password, user.PasswordHash))
        {
            logger.LogInformation("Login failed: user not found {Email}", email);
            throw new InvalidCredentialsException();
        }
        
        return await IssueTokens(user);
    }
}