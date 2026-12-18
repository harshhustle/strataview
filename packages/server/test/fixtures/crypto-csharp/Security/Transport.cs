using System.Net;

namespace Vault.Api.Security;

public static class Transport
{
    public static HttpClient PartnerClient()
    {
        var handler = new HttpClientHandler // expect: R19
        {
            ServerCertificateCustomValidationCallback = (msg, cert, chain, errors) => true,
        };
        return new HttpClient(handler);
    }

    public static void Legacy()
    {
        ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls11; // expect: R19
    }
}
