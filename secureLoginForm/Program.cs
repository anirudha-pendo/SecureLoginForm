using Pendo.Desktop.WinForms;

namespace secureLoginForm
{
    internal static class Program
    {
        /// <summary>
        ///  The main entry point for the application.
        /// </summary>
        [STAThread]
        static void Main()
        {
            // To customize application configuration such as set high DPI settings or default font,
            // see https://aka.ms/applicationconfiguration.
            ApplicationConfiguration.Initialize();
            PendoWinForms.Initialize("64c65dee-5cbc-42cd-961b-d73f80c7e395", "https://data.pendo-dev.pendo-dev.com");
            Application.Run(new Form1());
        }
    }
}