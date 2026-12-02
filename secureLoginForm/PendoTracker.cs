using System.Diagnostics;
using System.Net.Http;
using System.Text;
using System.Text.Json;

namespace secureLoginForm
{
    /// <summary>
    /// Sends Pendo Track Events to the Pendo Track API (POST /data/track).
    /// The integration key is read from the PENDO_TRACK_EVENT_SECRET environment
    /// variable so it never lives in source control. When the key is missing,
    /// events are skipped. Tracking failures never interrupt the login flow.
    /// </summary>
    internal static class PendoTracker
    {
        private const string DefaultDataHost = "data.pendo-dev.pendo-dev.com";
        private const string IntegrationKeyVariable = "PENDO_TRACK_EVENT_SECRET";
        private const string DataHostVariable = "PENDO_DATA_HOST";

        // This app has no account or tenant concept, so events use the "system" account.
        private const string DefaultAccountId = "system";

        private static readonly HttpClient httpClient = new HttpClient { Timeout = TimeSpan.FromSeconds(10) };

        /// <summary>
        /// Fire-and-forget: sends the event in the background so the UI thread is never blocked.
        /// </summary>
        public static void Track(string eventName, string visitorId, Dictionary<string, object> properties)
        {
            _ = TrackAsync(eventName, visitorId, properties);
        }

        private static async Task TrackAsync(string eventName, string visitorId, Dictionary<string, object> properties)
        {
            try
            {
                string? integrationKey = Environment.GetEnvironmentVariable(IntegrationKeyVariable);
                if (string.IsNullOrWhiteSpace(integrationKey))
                {
                    Debug.WriteLine($"Pendo tracking skipped for {eventName}: {IntegrationKeyVariable} is not set.");
                    return;
                }

                string? configuredHost = Environment.GetEnvironmentVariable(DataHostVariable);
                string dataHost = string.IsNullOrWhiteSpace(configuredHost) ? DefaultDataHost : configuredHost;

                var payload = new Dictionary<string, object>
                {
                    ["type"] = "track",
                    ["event"] = eventName,
                    ["visitorId"] = string.IsNullOrWhiteSpace(visitorId) ? "system" : visitorId,
                    ["accountId"] = DefaultAccountId,
                    ["timestamp"] = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(),
                    ["properties"] = properties,
                    ["context"] = new Dictionary<string, object>
                    {
                        ["userAgent"] = "secureLoginForm (Windows Forms)"
                    }
                };

                using (var request = new HttpRequestMessage(HttpMethod.Post, $"https://{dataHost}/data/track"))
                {
                    request.Headers.Add("x-pendo-integration-key", integrationKey);
                    request.Content = new StringContent(JsonSerializer.Serialize(payload), Encoding.UTF8, "application/json");

                    using (HttpResponseMessage response = await httpClient.SendAsync(request).ConfigureAwait(false))
                    {
                        if (!response.IsSuccessStatusCode)
                        {
                            Debug.WriteLine($"Pendo tracking failed for {eventName}: HTTP {(int)response.StatusCode}.");
                        }
                    }
                }
            }
            catch (Exception ex)
            {
                Debug.WriteLine($"Pendo tracking failed for {eventName}: {ex.Message}");
            }
        }
    }
}
