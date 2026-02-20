using Microsoft.EntityFrameworkCore;
using blocket_clone.Entities;

namespace blocket_clone.Data;

public class AppDbContext : DbContext
{
    public DbSet<User> Users { get; set; }

    public AppDbContext(DbContextOptions<AppDbContext> options)
        : base(options)
    {
    }
}