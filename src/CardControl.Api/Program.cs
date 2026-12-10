using System.Text.Json;
using System.Text.Json.Serialization;
using CardControl.Api.Clients;
using CardControl.Api.Configuration;
using CardControl.Api.Endpoints;
using CardControl.Api.Observability;
using CardControl.Api.Security;
using CardControl.Api.Services;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Diagnostics;
using Microsoft.Extensions.Diagnostics.HealthChecks;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;
using Microsoft.OpenApi;
using OpenTelemetry.Metrics;
using OpenTelemetry.Resources;
using OpenTelemetry.Trace;
using Polly;
using Polly.Timeout;
using Scalar.AspNetCore;

var builder = WebApplication.CreateBuilder(args);

builder.Services.ConfigureHttpJsonOptions(o =>
{
    o.SerializerOptions.Converters.Add(new JsonStringEnumConverter());
});

// Strongly-typed configuration with startup validation.
builder.Services.AddOptions<JwtOptions>()
    .BindConfiguration(JwtOptions.SectionName)
    .ValidateDataAnnotations()
    .ValidateOnStart();

builder.Services.AddOptions<JweOptions>()
    .BindConfiguration(JweOptions.SectionName)
    .ValidateDataAnnotations()
    .ValidateOnStart();

builder.Services.AddOptions<PartnerEntitlementOptions>()
    .BindConfiguration(PartnerEntitlementOptions.SectionName)
    .ValidateDataAnnotations()
    .ValidateOnStart();

builder.Services.AddOptions<DownstreamOptions>()
    .BindConfiguration(DownstreamOptions.SectionName)
    .ValidateDataAnnotations()
    .ValidateOnStart();

builder.Services.AddOptions<TelemetryOptions>()
    .BindConfiguration(TelemetryOptions.SectionName)
    .ValidateDataAnnotations()
    .ValidateOnStart();

builder.Services.AddProblemDetails();
builder.Services.AddOpenApi(options =>
{
    options.AddDocumentTransformer((document, _, _) =>
    {
        document.Info = new OpenApiInfo
        {
            Title = "Partner Card Control API",
            Version = "v1",
            Description = "Security-sensitive API for partner-initiated corporate card lock and unlock operations."
        };

        document.Components ??= new OpenApiComponents();
        document.Components.SecuritySchemes ??= new Dictionary<string, IOpenApiSecurityScheme>();
        document.Components.SecuritySchemes["Bearer"] = new OpenApiSecurityScheme
        {
            Type = SecuritySchemeType.Http,
            Scheme = "bearer",
            BearerFormat = "JWT",
            In = ParameterLocation.Header,
            Description = "OAuth 2.0 client_credentials JWT carrying the 'CardControl.Write' role."
        };

        document.Security ??= [];
        document.Security.Add(new OpenApiSecurityRequirement
        {
            [new OpenApiSecuritySchemeReference("Bearer", document)] = []
        });

        return Task.CompletedTask;
    });
});
builder.Services.AddDataProtection().UseEphemeralDataProtectionProvider();

// Authentication & Authorization.
builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
    .AddJwtBearer();

builder.Services.AddOptions<JwtBearerOptions>(JwtBearerDefaults.AuthenticationScheme)
    .Configure<IOptions<JwtOptions>>((jwtBearer, jwtConfig) =>
    {
        var cfg = jwtConfig.Value;
        jwtBearer.Authority = cfg.Authority;
        jwtBearer.Audience = cfg.Audience;
        jwtBearer.RequireHttpsMetadata = cfg.RequireHttpsMetadata;
        jwtBearer.MapInboundClaims = false;
        jwtBearer.TokenValidationParameters = new TokenValidationParameters
        {
            ValidateIssuer = true,
            ValidateAudience = true,
            ValidateLifetime = true,
            ValidateIssuerSigningKey = true,
            ClockSkew = TimeSpan.FromSeconds(cfg.ClockSkewSeconds),
            RoleClaimType = "roles",
            NameClaimType = "azp"
        };
        jwtBearer.Events = new JwtBearerEvents
        {
            OnChallenge = async context =>
            {
                context.HandleResponse();
                if (!context.Response.HasStarted)
                {
                    await CardControlEndpoints.Problem(
                        context.HttpContext,
                        StatusCodes.Status401Unauthorized,
                        "Unauthorized",
                        "Authentication required",
                        "A valid bearer access token is required.")
                        .ExecuteAsync(context.HttpContext);
                }
            },
            OnForbidden = async context =>
            {
                if (!context.Response.HasStarted)
                {
                    await CardControlEndpoints.Problem(
                        context.HttpContext,
                        StatusCodes.Status403Forbidden,
                        "Forbidden",
                        "Insufficient permissions",
                        $"Caller does not possess the required '{cfg.RequiredRole}' role.")
                        .ExecuteAsync(context.HttpContext);
                }
            }
        };
    });

var requiredRole = builder.Configuration.GetValue<string>($"{JwtOptions.SectionName}:RequiredRole") ?? "CardControl.Write";
builder.Services.AddAuthorizationBuilder()
    .AddPolicy("CardControlWrite", policy =>
        policy.RequireAuthenticatedUser()
              .RequireRole(requiredRole));

// Security & Application services.
builder.Services.AddSingleton<IJwePanDecryptor, JwePanDecryptor>();
builder.Services.AddSingleton<ICorporateEntitlementService, CorporateEntitlementService>();
builder.Services.AddScoped<ICardControlService, CardControlService>();

// Downstream HttpClients with Polly resilience (timeouts + bounded retries on transient errors).
builder.Services.AddHttpClient<ITokenisationClient, TokenisationClient>((sp, client) =>
{
    var downstream = sp.GetRequiredService<IOptions<DownstreamOptions>>().Value;
    client.BaseAddress = new Uri(downstream.TokenisationBaseUrl, UriKind.Absolute);
})
.AddResilienceHandler("tokenisation-resilience", (resilience, context) =>
{
    var downstream = context.ServiceProvider.GetRequiredService<IOptions<DownstreamOptions>>().Value;
    ConfigureDownstreamResilience(resilience, downstream);
});

builder.Services.AddHttpClient<ICardPlatformClient, CardPlatformClient>((sp, client) =>
{
    var downstream = sp.GetRequiredService<IOptions<DownstreamOptions>>().Value;
    client.BaseAddress = new Uri(downstream.CardPlatformBaseUrl, UriKind.Absolute);
})
.AddResilienceHandler("card-platform-resilience", (resilience, context) =>
{
    var downstream = context.ServiceProvider.GetRequiredService<IOptions<DownstreamOptions>>().Value;
    ConfigureDownstreamResilience(resilience, downstream);
});

// OpenTelemetry tracing and metrics.
var telemetryConfig = builder.Configuration.GetSection(TelemetryOptions.SectionName).Get<TelemetryOptions>() ?? new TelemetryOptions();
builder.Services.AddOpenTelemetry()
    .ConfigureResource(resource => resource.AddService(telemetryConfig.ServiceName))
    .WithTracing(tracing =>
    {
        tracing
            .AddSource(CardControlTelemetry.ServiceName)
            .AddAspNetCoreInstrumentation(o =>
            {
                o.Filter = ctx => !ctx.Request.Path.StartsWithSegments("/healthz") &&
                                  !ctx.Request.Path.StartsWithSegments("/readyz");
            })
            .AddHttpClientInstrumentation();

        if (telemetryConfig.EnableConsoleExporter)
            tracing.AddConsoleExporter();

        if (!string.IsNullOrWhiteSpace(telemetryConfig.OtlpEndpoint))
            tracing.AddOtlpExporter(o => o.Endpoint = new Uri(telemetryConfig.OtlpEndpoint));
    })
    .WithMetrics(metrics =>
    {
        metrics
            .AddMeter(CardControlTelemetry.ServiceName)
            .AddAspNetCoreInstrumentation()
            .AddHttpClientInstrumentation();

        if (telemetryConfig.EnableConsoleExporter)
            metrics.AddConsoleExporter();

        if (!string.IsNullOrWhiteSpace(telemetryConfig.OtlpEndpoint))
            metrics.AddOtlpExporter(o => o.Endpoint = new Uri(telemetryConfig.OtlpEndpoint));
    });

builder.Services.AddHealthChecks()
    .AddCheck("jwe-keyring", (Func<HealthCheckResult>)(() => HealthCheckResult.Healthy()));

var app = builder.Build();

// Force JWE keyring resolution at startup so missing keys fail fast.
_ = app.Services.GetRequiredService<IJwePanDecryptor>();

app.UseExceptionHandler(exceptionApp =>
{
    exceptionApp.Run(async context =>
    {
        var feature = context.Features.Get<IExceptionHandlerFeature>();
        var exception = feature?.Error;

        if (exception is BadHttpRequestException || exception is JsonException)
        {
            await CardControlEndpoints.Problem(
                context,
                StatusCodes.Status400BadRequest,
                "InvalidRequest",
                "Invalid request payload",
                "The request body is malformed or contains an unsupported field value.")
                .ExecuteAsync(context);
            return;
        }

        await CardControlEndpoints.Problem(
            context,
            StatusCodes.Status500InternalServerError,
            "InternalError",
            "Unexpected error",
            "An unexpected error occurred while processing the request.")
            .ExecuteAsync(context);
    });
});

if (app.Environment.IsDevelopment())
{
    app.MapOpenApi();
    app.MapScalarApiReference(options =>
    {
        options
            .WithTitle("Partner Card Control API")
            .WithDefaultHttpClient(ScalarTarget.CSharp, ScalarClient.HttpClient);
    });
}

app.UseAuthentication();
app.UseAuthorization();

app.MapGet("/healthz", () => Results.Ok(new { status = "ok" })).AllowAnonymous();
app.MapGet("/readyz", (IJwePanDecryptor decryptor) =>
    decryptor.LoadedKeyCount > 0
        ? Results.Ok(new { status = "ready", keysLoaded = decryptor.LoadedKeyCount })
        : Results.StatusCode(StatusCodes.Status503ServiceUnavailable))
    .AllowAnonymous();

app.MapCardControlEndpoints();

app.Run();

static void ConfigureDownstreamResilience(
    ResiliencePipelineBuilder<HttpResponseMessage> builder,
    DownstreamOptions options)
{
    builder.AddTimeout(TimeSpan.FromSeconds(options.TotalRequestTimeoutSeconds));

    if (options.MaxRetryAttempts > 0)
    {
        builder.AddRetry(new Microsoft.Extensions.Http.Resilience.HttpRetryStrategyOptions
        {
            MaxRetryAttempts = options.MaxRetryAttempts,
            Delay = TimeSpan.FromMilliseconds(150),
            BackoffType = DelayBackoffType.Exponential,
            UseJitter = true,
            ShouldHandle = args => ValueTask.FromResult(
                args.Outcome.Exception is HttpRequestException or TimeoutRejectedException ||
                (args.Outcome.Result is { StatusCode: System.Net.HttpStatusCode.ServiceUnavailable or System.Net.HttpStatusCode.RequestTimeout }))
        });
    }

    builder.AddTimeout(TimeSpan.FromSeconds(options.AttemptTimeoutSeconds));
}

public partial class Program;
