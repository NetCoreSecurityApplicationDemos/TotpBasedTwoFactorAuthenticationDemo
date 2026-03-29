using Microsoft.AspNetCore.Http.HttpResults;
using OtpNet;
using QRCoder;
using Scalar.AspNetCore;
using System.Text.Json.Serialization;

namespace TotpBasedTwoFactorAuthenticationDemo
{
    public class Program
    {
        public static void Main(string[] args)
        {
            var builder = WebApplication.CreateSlimBuilder(args);

            builder.Services.ConfigureHttpJsonOptions(options =>
            {
                options.SerializerOptions.TypeInfoResolverChain.Insert(0, AppJsonSerializerContext.Default);
            });

            // Learn more about configuring OpenAPI at https://aka.ms/aspnet/openapi
            builder.Services.AddOpenApi();

            var app = builder.Build();

            if (app.Environment.IsDevelopment())
            {
                app.MapOpenApi();
                app.MapScalarApiReference();
            }

            // HER CLIENT BIR SIR            
            byte[] secretKey = KeyGeneration.GenerateRandomKey();
            string base32SecretKey = Base32Encoding.ToString(secretKey);

            const string issuer = "OtpAuthDemo";
            const string user = "user@example.com";

            /*
             * EscapeDataString --> 
               Boşluk ve özel karakterler % işareti ve onaltılık kodla çevrilir:
               Karakter	Encoded Hali
               Boşluk  	%20
               @	    %40
               #	    %23
               &	    %26
               :	    %3A
               /	    %2F               
             */

            app.MapGet("opt/qrcode", () =>
            {
                string escapedIssuer = Uri.EscapeDataString(issuer);
                string escapedUser = Uri.EscapeDataString(user);

                //otpauth://totp/[ISSUER]:[USER]?secret=[SECRET]&issuer=[ISSUER]&digits=6&period=30
                string otpUri = $"otpauth://totp/{escapedIssuer}:{escapedUser}?secret={base32SecretKey}&issuer={escapedIssuer}&digits=6&period=30";

                using var qrCodeGen = new QRCodeGenerator();
                using var qrCodeData = qrCodeGen.CreateQrCode(otpUri, QRCodeGenerator.ECCLevel.Q);
                using var qrCode = new PngByteQRCode(qrCodeData);

                byte[] qrCodeImage = qrCode.GetGraphic(10);

                return Results.File(qrCodeImage, "image/png", "qrcode.png");
            })
            .Produces(200, contentType: "image/png")
            .WithName("GetQRCode")
            .WithOpenApi();

            app.MapPost("otp/validate", (ValidateOtpRequest request) =>
            {
                var totp = new Totp(secretKey);

                bool isValid = totp.VerifyTotp(request.Code,
                                                out var timeStepMatched,
                                                VerificationWindow.RfcSpecifiedNetworkDelay);

                return Results.Ok(isValid);
            });



            Todo[] sampleTodos =
            [
                new(1, "Walk the dog"),
                new(2, "Do the dishes", DateOnly.FromDateTime(DateTime.Now)),
                new(3, "Do the laundry", DateOnly.FromDateTime(DateTime.Now.AddDays(1))),
                new(4, "Clean the bathroom"),
                new(5, "Clean the car", DateOnly.FromDateTime(DateTime.Now.AddDays(2)))
            ];

            var todosApi = app.MapGroup("/todos");
            todosApi.MapGet("/", () => sampleTodos)
                    .WithName("GetTodos");

            todosApi.MapGet("/{id}", Results<Ok<Todo>, NotFound> (int id) =>
                sampleTodos.FirstOrDefault(a => a.Id == id) is { } todo
                    ? TypedResults.Ok(todo)
                    : TypedResults.NotFound())
                .WithName("GetTodoById");

            app.Run();
        }
    }

    public record Todo(int Id, string? Title, DateOnly? DueBy = null, bool IsComplete = false);

    [JsonSerializable(typeof(Todo[]))]
    [JsonSerializable(typeof(ValidateOtpRequest))]
    internal partial class AppJsonSerializerContext : JsonSerializerContext
    {

    }

    internal record ValidateOtpRequest(string Code);
}
