using blocket_clone.DTOs;
using blocket_clone.Services;
using Microsoft.AspNetCore.Mvc;

namespace blocket_clone.Controllers;

[ApiController]
[Route("api/[controller]")]
public class AuthController : ControllerBase
{
    private readonly AuthService _authService;
    private readonly ILogger<AuthController> _logger;

    public AuthController(AuthService authService, ILogger<AuthController> logger)
    {
        _authService = authService;
        _logger = logger;
    }

    [HttpPost("login")]
    public async Task<IActionResult> Login([FromBody] LoginRequest req)
    {
        try
        {
            var tokens = await _authService.Authenticate(req.Email, req.Password);
            SetRefreshCookie(tokens.refreshToken);

            return Ok(new
            {
                AccessToken = tokens.accessToken
            });
        }
        catch (InvalidCredentialsException)
        {
            return Unauthorized("Invalid email or password.");
        }
        catch (Exception e)
        {
            _logger.LogError(e, "Unexpected error during login for email {Email}", req.Email);
            return StatusCode(500, "An unexpected error occurred.");
        }
    }

    [HttpPost("register")]
    public async Task<IActionResult> Register([FromBody] RegisterRequest req)
    {
        try
        {
            var tokens = await _authService.Register(req.Email, req.Password);
            SetRefreshCookie(tokens.refreshToken);
            return Ok(new
            {
                AccessToken = tokens.accessToken,
            });
        }
        catch (EmailAlreadyExistsException)
        {
            return Conflict("An account with this email already exists.");
        }
        catch (Exception e)
        {
            _logger.LogError(e, "Unexpected error during register for email {Email}", req.Email);
            return StatusCode(500, "An unexpected error occurred.");
        }
    }
    
    private void SetRefreshCookie(string refreshToken)
    {
        var isProd = Environment.GetEnvironmentVariable("environment") == "Production";
        Response.Cookies.Append("refreshToken", refreshToken, new CookieOptions
        {
            HttpOnly = true,
            Secure = isProd,
            SameSite = SameSiteMode.Lax,
            Expires = DateTime.UtcNow.AddDays(1),
            Path = "/api/auth/refresh"
        });
    }
}