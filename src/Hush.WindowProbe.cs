using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text;

namespace Hush.WindowProbe
{
    internal static class Program
    {
        private delegate bool EnumWindowsProc(IntPtr hWnd, IntPtr lParam);

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct STARTUPINFO
        {
            public int cb;
            public string lpReserved;
            public string lpDesktop;
            public string lpTitle;
            public int dwX;
            public int dwY;
            public int dwXSize;
            public int dwYSize;
            public int dwXCountChars;
            public int dwYCountChars;
            public int dwFillAttribute;
            public int dwFlags;
            public short wShowWindow;
            public short cbReserved2;
            public IntPtr lpReserved2;
            public IntPtr hStdInput;
            public IntPtr hStdOutput;
            public IntPtr hStdError;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct PROCESS_INFORMATION
        {
            public IntPtr hProcess;
            public IntPtr hThread;
            public int dwProcessId;
            public int dwThreadId;
        }

        private const uint CREATE_UNICODE_ENVIRONMENT = 0x00000400;
        private const uint CREATE_NO_WINDOW = 0x08000000;
        private const uint WAIT_OBJECT_0 = 0;

        [DllImport("user32.dll")]
        private static extern bool EnumWindows(EnumWindowsProc callback, IntPtr lParam);

        [DllImport("user32.dll")]
        private static extern bool IsWindowVisible(IntPtr hWnd);

        [DllImport("user32.dll")]
        private static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint processId);

        [DllImport("wtsapi32.dll", SetLastError = true)]
        private static extern bool WTSQueryUserToken(uint sessionId, out IntPtr token);

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool CreateProcessAsUser(
            IntPtr token,
            string applicationName,
            StringBuilder commandLine,
            IntPtr processAttributes,
            IntPtr threadAttributes,
            bool inheritHandles,
            uint creationFlags,
            IntPtr environment,
            string currentDirectory,
            ref STARTUPINFO startupInfo,
            out PROCESS_INFORMATION processInformation);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern uint WaitForSingleObject(IntPtr handle, uint milliseconds);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetExitCodeProcess(IntPtr process, out uint exitCode);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool CloseHandle(IntPtr handle);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool TerminateProcess(IntPtr process, uint exitCode);

        [DllImport("userenv.dll", SetLastError = true)]
        private static extern bool CreateEnvironmentBlock(out IntPtr environment, IntPtr token, bool inherit);

        [DllImport("userenv.dll", SetLastError = true)]
        private static extern bool DestroyEnvironmentBlock(IntPtr environment);

        private static int Main(string[] args)
        {
            try
            {
                if (args.Length == 0 || string.Equals(args[0], "--list-windows", StringComparison.OrdinalIgnoreCase))
                {
                    string outputPath = null;
                    if (args.Length == 3 && string.Equals(args[1], "--output", StringComparison.OrdinalIgnoreCase))
                    {
                        outputPath = args[2];
                    }
                    else if (args.Length > 1)
                    {
                        return 1;
                    }

                    int[] ids = GetVisibleWindowProcessIds();
                    string[] lines = new string[ids.Length];
                    for (int i = 0; i < ids.Length; i++)
                    {
                        lines[i] = ids[i].ToString(CultureInfo.InvariantCulture);
                    }

                    if (!string.IsNullOrEmpty(outputPath))
                    {
                        File.WriteAllLines(outputPath, lines, Encoding.ASCII);
                    }
                    else
                    {
                        for (int i = 0; i < lines.Length; i++)
                        {
                            Console.WriteLine(lines[i]);
                        }
                    }

                    return 0;
                }

                if (string.Equals(args[0], "--probe-session", StringComparison.OrdinalIgnoreCase))
                {
                    if (args.Length != 2 && args.Length != 4)
                    {
                        return 1;
                    }

                    int sessionId;
                    if (!int.TryParse(args[1], out sessionId) || sessionId < 0)
                    {
                        return 1;
                    }

                    int timeoutMs = 15000;
                    if (args.Length == 4)
                    {
                        if (!string.Equals(args[2], "--timeout", StringComparison.OrdinalIgnoreCase) ||
                            !int.TryParse(args[3], out timeoutMs) || timeoutMs <= 0)
                        {
                            return 1;
                        }
                    }

                    int[] ids;
                    if (!TryProbeSession(sessionId, timeoutMs, out ids))
                    {
                        return 1;
                    }

                    for (int i = 0; i < ids.Length; i++)
                    {
                        Console.WriteLine(ids[i]);
                    }

                    return 0;
                }

                return 1;
            }
            catch
            {
                return 1;
            }
        }

        private static int[] GetVisibleWindowProcessIds()
        {
            var ids = new HashSet<int>();
            bool complete = EnumWindows(delegate(IntPtr hWnd, IntPtr lParam)
            {
                if (!IsWindowVisible(hWnd))
                {
                    return true;
                }

                uint processId;
                if (GetWindowThreadProcessId(hWnd, out processId) == 0 || processId == 0)
                {
                    return false;
                }
                ids.Add((int)processId);

                return true;
            }, IntPtr.Zero);

            if (!complete)
            {
                throw new InvalidOperationException("Window enumeration incomplete.");
            }

            var result = new int[ids.Count];
            ids.CopyTo(result);
            Array.Sort(result);
            return result;
        }

        private static string GetUserTempPath(IntPtr environment)
        {
            IntPtr cursor = environment;
            while (Marshal.ReadInt16(cursor) != 0)
            {
                string entry = Marshal.PtrToStringUni(cursor);
                if (entry == null)
                {
                    break;
                }

                if (entry.StartsWith("TEMP=", StringComparison.OrdinalIgnoreCase))
                {
                    return entry.Substring(5);
                }

                cursor = IntPtr.Add(cursor, (entry.Length + 1) * 2);
            }

            return null;
        }

        private static string QuoteArg(string value)
        {
            return "\"" + value.Replace("\"", "\\\"") + "\"";
        }

        // Accept only the decimal PID records emitted by --list-windows.
        // An empty file is a valid result, but a malformed record invalidates the entire probe.
        internal static bool TryParseProcessIds(IEnumerable<string> lines, out int[] processIds)
        {
            processIds = null;
            var parsed = new SortedSet<int>();
            foreach (string line in lines)
            {
                int pid;
                if (!int.TryParse(line, NumberStyles.None, CultureInfo.InvariantCulture, out pid) ||
                    pid <= 0 || line != pid.ToString(CultureInfo.InvariantCulture))
                {
                    return false;
                }

                parsed.Add(pid);
            }

            processIds = new int[parsed.Count];
            parsed.CopyTo(processIds);
            return true;
        }

        private static bool TryProbeSession(int sessionId, int timeoutMilliseconds, out int[] processIds)
        {
            processIds = null;
            IntPtr token = IntPtr.Zero;
            IntPtr environment = IntPtr.Zero;
            string outputPath = null;
            PROCESS_INFORMATION pi = new PROCESS_INFORMATION();

            try
            {
                if (!WTSQueryUserToken((uint)sessionId, out token))
                {
                    return false;
                }

                if (!CreateEnvironmentBlock(out environment, token, false))
                {
                    return false;
                }

                string userTemp = GetUserTempPath(environment);
                if (string.IsNullOrEmpty(userTemp) || !Directory.Exists(userTemp))
                {
                    return false;
                }

                outputPath = Path.Combine(userTemp, "Hush-window-" + Guid.NewGuid().ToString("N") + ".txt");
                string executable = Assembly.GetExecutingAssembly().Location;
                if (string.IsNullOrEmpty(executable) || !File.Exists(executable))
                {
                    return false;
                }

                var commandLine = new StringBuilder(
                    QuoteArg(executable) + " --list-windows --output " + QuoteArg(outputPath));

                var si = new STARTUPINFO();
                si.cb = Marshal.SizeOf(typeof(STARTUPINFO));
                si.lpDesktop = "winsta0\\default";

                if (!CreateProcessAsUser(
                    token,
                    executable,
                    commandLine,
                    IntPtr.Zero,
                    IntPtr.Zero,
                    false,
                    CREATE_UNICODE_ENVIRONMENT | CREATE_NO_WINDOW,
                    environment,
                    null,
                    ref si,
                    out pi))
                {
                    return false;
                }

                uint waitResult = WaitForSingleObject(pi.hProcess, (uint)timeoutMilliseconds);
                if (waitResult != WAIT_OBJECT_0)
                {
                    TerminateProcess(pi.hProcess, 1);
                    return false;
                }

                uint exitCode;
                if (!GetExitCodeProcess(pi.hProcess, out exitCode) || exitCode != 0)
                {
                    return false;
                }

                if (!File.Exists(outputPath))
                {
                    return false;
                }

                return TryParseProcessIds(File.ReadLines(outputPath, Encoding.ASCII), out processIds);
            }
            finally
            {
                if (!string.IsNullOrEmpty(outputPath))
                {
                    try
                    {
                        if (File.Exists(outputPath))
                        {
                            File.Delete(outputPath);
                        }
                    }
                    catch
                    {
                        // Best-effort cleanup of temp probe output.
                    }
                }

                if (pi.hThread != IntPtr.Zero) CloseHandle(pi.hThread);
                if (pi.hProcess != IntPtr.Zero) CloseHandle(pi.hProcess);
                if (environment != IntPtr.Zero) DestroyEnvironmentBlock(environment);
                if (token != IntPtr.Zero) CloseHandle(token);
            }
        }
    }
}
