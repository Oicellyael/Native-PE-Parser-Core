using SysScanner.Api.Services;
using Microsoft.AspNetCore.Http.Features; 
using Microsoft.AspNetCore.Server.Kestrel.Core;

var builder = WebApplication.CreateBuilder(args);

builder.WebHost.ConfigureKestrel(options =>
{

    options.Limits.MaxRequestBodySize = 500 * 1024 * 1024; 
});


builder.Services.Configure<FormOptions>(options =>
{
    options.MultipartBodyLengthLimit = 500 * 1024 * 1024; 
});

builder.Services.AddEndpointsApiExplorer();
builder.Services.AddSwaggerGen();
builder.Services.AddTransient<PeParserService>();

var app = builder.Build();
app.UseStaticFiles();

// Включаем сам Swagger (только в режиме разработки)
if (app.Environment.IsDevelopment())
{
    app.UseSwagger();
    app.UseSwaggerUI(options =>
    {
        options.SwaggerEndpoint("/swagger/v1/swagger.json", "SysScanner API v1");
        options.DocumentTitle = "SysScanner API Docs";
        options.DefaultModelsExpandDepth(-1);
        options.DocExpansion(Swashbuckle.AspNetCore.SwaggerUI.DocExpansion.None);
        options.DisplayRequestDuration();
        options.EnableTryItOutByDefault();
        options.InjectStylesheet("/swagger-ui/custom.css");
    });
}

app.MapPost("scan-pe-file", async (IFormFile file, PeParserService parser) => {
    if (file == null || file.Length == 0)
        return Results.BadRequest("File is required");

    var result = await parser.ParsePeFileAsync(file.OpenReadStream());
    if (result is null)
        return Results.BadRequest("Invalid PE file");

    return Results.Ok(result);
})
.WithName("ScanPeFile")
.WithSummary("Scan uploaded PE file")
.WithDescription("Uploads a file, validates PE headers, and returns parsed metadata.")
.WithTags("Scanner")
.DisableAntiforgery();



app.Run();