/*******************************************************************************
*
*  (C) COPYRIGHT AUTHORS, 2026
*
*  TITLE:       PROGRAM.CS
*
*  VERSION:     1.00
*
*  DATE:        12 Apr 2026
*
*  Defender Rules Plus.
*
* THIS CODE AND INFORMATION IS PROVIDED "AS IS" WITHOUT WARRANTY OF
* ANY KIND, EITHER EXPRESSED OR IMPLIED, INCLUDING BUT NOT LIMITED
* TO THE IMPLIED WARRANTIES OF MERCHANTABILITY AND/OR FITNESS FOR A
* PARTICULAR PURPOSE.
*
*******************************************************************************/
using System.Text;

public static class DefenderRulesPlus
{
    private const byte SIG_TYPE_THREAT_BEGIN = 0x5C;
    private const byte SIG_TYPE_THREAT_END = 0x5D;
    private const int PROGRESS_STEP_BYTES = 16 * 1024 * 1024;

    private static readonly string[] SignatureTypeNames = BuildSignatureTypeNames();

    public sealed class Options
    {
        public string FilePath { get; set; } = string.Empty;
        public string OutputDirectory { get; set; } = string.Empty;
        public string CatalogPath { get; set; } = string.Empty;
        public string ThreatFilter { get; set; } = string.Empty;
        public bool Quiet { get; set; }
        public bool NoExport { get; set; }
        public bool StatsOnly { get; set; }
        public bool Html { get; set; }
    }

    public sealed class Threat
    {
        public uint ThreatId { get; set; }
        public string ThreatNameFromFile { get; set; } = string.Empty;
        public string ThreatNameFromCatalog { get; set; } = string.Empty;
        public int BeginPosition { get; set; }
        public int EndPosition { get; set; }
        public Dictionary<string, long> SignatureStats { get; } = new(StringComparer.Ordinal);

        public string ResolvedThreatName
        {
            get
            {
                if (!string.IsNullOrWhiteSpace(ThreatNameFromCatalog))
                    return ThreatNameFromCatalog;
                if (!string.IsNullOrWhiteSpace(ThreatNameFromFile))
                    return ThreatNameFromFile;
                return $"Threat_{ThreatId}";
            }
        }
    }

    public sealed class ParserStats
    {
        public long TotalRecords;
        public long ThreatBegins;
        public long ThreatEnds;
        public long ExportedThreats;
        public long SkippedThreats;
        public long FilterMatchedThreats;
        public long UnknownSignatureBytesSkipped;
        public Dictionary<byte, long> UnknownSignatureTypes { get; } = new();
    }

    private static readonly Dictionary<uint, Threat> Threats = new();
    private static readonly Dictionary<uint, string> ThreatDictionary = new();

    /// <summary>
    /// Entry point of the application.
    /// </summary>
    /// <param name="args"></param>
    /// <returns></returns>
    public static int Main(string[] args)
    {
        Options options;

        Console.WriteLine("DefenderRulesPlus (DRP)");
        Console.WriteLine("https://github.com/hfiref0x/DefenderRulesPlus");
        Console.WriteLine("Based on https://github.com/andreacristaldi/DefenderRules");
        Console.WriteLine();

	//TBD
        
        return 0;
    }

    /// <summary>
    /// Parses the raw command-line argument array into an <see cref="Options"/> instance.
    /// </summary>
    /// <param name="args"></param>
    /// <param name="options"></param>
    /// <returns></returns>
    private static bool TryParseArguments(string[] args, out Options options)
    {
        List<string> positional = new();
        options = new Options();

        for (int i = 0; i < args.Length; i++)
        {
            string arg = args[i];

            if (arg.Equals("--quiet", StringComparison.OrdinalIgnoreCase))
            {
                options.Quiet = true;
            }
            else if (arg.Equals("--no-export", StringComparison.OrdinalIgnoreCase))
            {
                options.NoExport = true;
            }
            else if (arg.Equals("--stats-only", StringComparison.OrdinalIgnoreCase))
            {
                options.StatsOnly = true;
                options.NoExport = true;
            }
            else if (arg.Equals("--html", StringComparison.OrdinalIgnoreCase))
            {
                options.Html = true;
            }
            else if (arg.Equals("--catalog", StringComparison.OrdinalIgnoreCase))
            {
                if (i + 1 >= args.Length)
                    return false;

                options.CatalogPath = args[++i];
            }
            else if (arg.Equals("--threat", StringComparison.OrdinalIgnoreCase))
            {
                if (i + 1 >= args.Length)
                    return false;

                options.ThreatFilter = args[++i];
            }
            else if (arg.StartsWith("--", StringComparison.Ordinal))
            {
                return false;
            }
            else
            {
                positional.Add(arg);
            }
        }

        if (positional.Count != 2)
            return false;

        options.FilePath = positional[0];
        options.OutputDirectory = positional[1];
        return true;
    }

    /// <summary>
    /// Prints the command-line usage synopsis and illustrative examples to standard output.
    /// </summary>
    private static void PrintUsage()
    {
        Console.WriteLine("Usage:");
        Console.WriteLine("  DRP <FilePath> <OutputDirectory> [--catalog <CatalogCsv>] [--threat <substring>] [--quiet] [--no-export] [--stats-only] [--html]");
        Console.WriteLine();
        Console.WriteLine("Examples:");
        Console.WriteLine("  DRP mpavbase.extracted out");
        Console.WriteLine("  DRP mpavbase.extracted out --catalog defender.csv");
        Console.WriteLine("  DRP mpavbase.extracted out --threat Sirefef");
        Console.WriteLine("  DRP mpavbase.extracted out --quiet --stats-only");
        Console.WriteLine("  DRP mpavbase.extracted out --html");
    }

    /// <summary>
    /// Increments the occurrence counter for an unrecognised signature type byte in the
    /// provided <see cref="ParserStats"/> instance and increments the total unknown-bytes-
    /// skipped counter by one.
    /// </summary>
    /// <param name="stats"></param>
    /// <param name="signatureTypeValue"></param>
    private static void TrackUnknown(ParserStats stats, byte signatureTypeValue)
    {
        if (!stats.UnknownSignatureTypes.TryAdd(signatureTypeValue, 1))
            stats.UnknownSignatureTypes[signatureTypeValue]++;

        stats.UnknownSignatureBytesSkipped++;
    }

    /// <summary>
    /// Reads a 16-bit unsigned integer from <paramref name="data"/> at the given
    /// <paramref name="offset"/> using little-endian byte order.
    /// </summary>
    /// <param name="data"></param>
    /// <param name="offset"></param>
    /// <returns></returns>
    private static ushort ReadUInt16LE(byte[] data, int offset)
    {
        return (ushort)(data[offset] | (data[offset + 1] << 8));
    }

    /// <summary>
    /// Reads a 32-bit unsigned integer from <paramref name="data"/> at the given
    /// <paramref name="offset"/> using little-endian byte order.
    /// </summary>
    /// <param name="data"></param>
    /// <param name="offset"></param>
    /// <returns></returns>
    private static uint ReadUInt32LE(byte[] data, int offset)
    {
        return (uint)(
            data[offset] |
            (data[offset + 1] << 8) |
            (data[offset + 2] << 16) |
            (data[offset + 3] << 24));
    }

    /// <summary>
    /// Maps a raw signature type byte to its symbolic name string by indexing into the
    /// pre-built <see cref="SignatureTypeNames"/> lookup table.
    /// </summary>
    /// <param name="signatureType"></param>
    /// <returns></returns>
    private static string GetSignatureTypeName(byte signatureType)
    {
        return SignatureTypeNames[signatureType];
    }

    /// <summary>
    /// Builds and returns the 256-element signature type name lookup table, indexed by
    /// raw byte value. 
    /// </summary>
    /// <returns></returns>
    private static string[] BuildSignatureTypeNames()
    {
        string[] names = new string[256];

        for (int i = 0; i < names.Length; i++)
            names[i] = "SIGNATURE_TYPE_UNKNOWN";

        names[0x01] = "SIGNATURE_TYPE_RESERVED";
        names[0x02] = "SIGNATURE_TYPE_VOLATILE_THREAT_INFO";
        names[0x03] = "SIGNATURE_TYPE_VOLATILE_THREAT_ID";
        names[0x11] = "SIGNATURE_TYPE_CKOLDREC";
        names[0x20] = "SIGNATURE_TYPE_KVIR32";
        names[0x21] = "SIGNATURE_TYPE_POLYVIR32";
        names[0x27] = "SIGNATURE_TYPE_NSCRIPT_NORMAL";
        names[0x28] = "SIGNATURE_TYPE_NSCRIPT_SP";
        names[0x29] = "SIGNATURE_TYPE_NSCRIPT_BRUTE";
        names[0x2C] = "SIGNATURE_TYPE_NSCRIPT_CURE";
        names[0x30] = "SIGNATURE_TYPE_TITANFLT";
        names[0x3D] = "SIGNATURE_TYPE_PEFILE_CURE";
        names[0x3E] = "SIGNATURE_TYPE_MAC_CURE";
        names[0x40] = "SIGNATURE_TYPE_SIGTREE";
        names[0x41] = "SIGNATURE_TYPE_SIGTREE_EXT";
        names[0x42] = "SIGNATURE_TYPE_MACRO_PCODE";
        names[0x43] = "SIGNATURE_TYPE_MACRO_SOURCE";
        names[0x44] = "SIGNATURE_TYPE_BOOT";
        names[0x49] = "SIGNATURE_TYPE_CLEANSCRIPT";
        names[0x4A] = "SIGNATURE_TYPE_TARGET_SCRIPT";
        names[0x50] = "SIGNATURE_TYPE_CKSIMPLEREC";
        names[0x51] = "SIGNATURE_TYPE_PATTMATCH";
        names[0x53] = "SIGNATURE_TYPE_RPFROUTINE";
        names[0x55] = "SIGNATURE_TYPE_NID";
        names[0x56] = "SIGNATURE_TYPE_GENSFX";
        names[0x57] = "SIGNATURE_TYPE_UNPLIB";
        names[0x58] = "SIGNATURE_TYPE_DEFAULTS";
        names[0x5B] = "SIGNATURE_TYPE_DBVAR";
        names[0x5C] = "SIGNATURE_TYPE_THREAT_BEGIN";
        names[0x5D] = "SIGNATURE_TYPE_THREAT_END";
        names[0x5E] = "SIGNATURE_TYPE_FILENAME";
        names[0x5F] = "SIGNATURE_TYPE_FILEPATH";
        names[0x60] = "SIGNATURE_TYPE_FOLDERNAME";
        names[0x61] = "SIGNATURE_TYPE_PEHSTR";
        names[0x62] = "SIGNATURE_TYPE_LOCALHASH";
        names[0x63] = "SIGNATURE_TYPE_REGKEY";
        names[0x64] = "SIGNATURE_TYPE_HOSTSENTRY";
        names[0x67] = "SIGNATURE_TYPE_STATIC";
        names[0x69] = "SIGNATURE_TYPE_LATENT_THREAT";
        names[0x6A] = "SIGNATURE_TYPE_REMOVAL_POLICY";
        names[0x6B] = "SIGNATURE_TYPE_WVT_EXCEPTION";
        names[0x6C] = "SIGNATURE_TYPE_REVOKED_CERTIFICATE";
        names[0x70] = "SIGNATURE_TYPE_TRUSTED_PUBLISHER";
        names[0x71] = "SIGNATURE_TYPE_ASEP_FILEPATH";
        names[0x73] = "SIGNATURE_TYPE_DELTA_BLOB";
        names[0x74] = "SIGNATURE_TYPE_DELTA_BLOB_RECINFO";
        names[0x75] = "SIGNATURE_TYPE_ASEP_FOLDERNAME";
        names[0x77] = "SIGNATURE_TYPE_PATTMATCH_V2";
        names[0x78] = "SIGNATURE_TYPE_PEHSTR_EXT";
        names[0x79] = "SIGNATURE_TYPE_VDLL_X86";
        names[0x7A] = "SIGNATURE_TYPE_VERSIONCHECK";
        names[0x7B] = "SIGNATURE_TYPE_SAMPLE_REQUEST";
        names[0x7C] = "SIGNATURE_TYPE_VDLL_X64";
        names[0x7E] = "SIGNATURE_TYPE_SNID";
        names[0x7F] = "SIGNATURE_TYPE_FOP";
        names[0x80] = "SIGNATURE_TYPE_KCRCE";
        names[0x83] = "SIGNATURE_TYPE_VFILE";
        names[0x84] = "SIGNATURE_TYPE_SIGFLAGS";
        names[0x85] = "SIGNATURE_TYPE_PEHSTR_EXT2";
        names[0x86] = "SIGNATURE_TYPE_PEMAIN_LOCATOR";
        names[0x87] = "SIGNATURE_TYPE_PESTATIC";
        names[0x88] = "SIGNATURE_TYPE_UFSP_DISABLE";
        names[0x89] = "SIGNATURE_TYPE_FOPEX";
        names[0x8A] = "SIGNATURE_TYPE_PEPCODE";
        names[0x8B] = "SIGNATURE_TYPE_IL_PATTERN";
        names[0x8C] = "SIGNATURE_TYPE_ELFHSTR_EXT";
        names[0x8D] = "SIGNATURE_TYPE_MACHOHSTR_EXT";
        names[0x8E] = "SIGNATURE_TYPE_DOSHSTR_EXT";
        names[0x8F] = "SIGNATURE_TYPE_MACROHSTR_EXT";
        names[0x90] = "SIGNATURE_TYPE_TARGET_SCRIPT_PCODE";
        names[0x91] = "SIGNATURE_TYPE_VDLL_IA64";
        names[0x95] = "SIGNATURE_TYPE_PEBMPAT";
        names[0x96] = "SIGNATURE_TYPE_AAGGREGATOR";
        names[0x97] = "SIGNATURE_TYPE_SAMPLE_REQUEST_BY_NAME";
        names[0x98] = "SIGNATURE_TYPE_REMOVAL_POLICY_BY_NAME";
        names[0x99] = "SIGNATURE_TYPE_TUNNEL_X86";
        names[0x9A] = "SIGNATURE_TYPE_TUNNEL_X64";
        names[0x9B] = "SIGNATURE_TYPE_TUNNEL_IA64";
        names[0x9C] = "SIGNATURE_TYPE_VDLL_ARM";
        names[0x9D] = "SIGNATURE_TYPE_THREAD_X86";
        names[0x9E] = "SIGNATURE_TYPE_THREAD_X64";
        names[0x9F] = "SIGNATURE_TYPE_THREAD_IA64";
        names[0xA0] = "SIGNATURE_TYPE_FRIENDLYFILE_SHA256";
        names[0xA1] = "SIGNATURE_TYPE_FRIENDLYFILE_SHA512";
        names[0xA2] = "SIGNATURE_TYPE_SHARED_THREAT";
        names[0xA3] = "SIGNATURE_TYPE_VDM_METADATA";
        names[0xA4] = "SIGNATURE_TYPE_VSTORE";
        names[0xA5] = "SIGNATURE_TYPE_VDLL_SYMINFO";
        names[0xA6] = "SIGNATURE_TYPE_IL2_PATTERN";
        names[0xA7] = "SIGNATURE_TYPE_BM_STATIC";
        names[0xA8] = "SIGNATURE_TYPE_BM_INFO";
        names[0xA9] = "SIGNATURE_TYPE_NDAT";
        names[0xAA] = "SIGNATURE_TYPE_FASTPATH_DATA";
        names[0xAB] = "SIGNATURE_TYPE_FASTPATH_SDN";
        names[0xAC] = "SIGNATURE_TYPE_DATABASE_CERT";
        names[0xAD] = "SIGNATURE_TYPE_SOURCE_INFO";
        names[0xAE] = "SIGNATURE_TYPE_HIDDEN_FILE";
        names[0xAF] = "SIGNATURE_TYPE_COMMON_CODE";
        names[0xB0] = "SIGNATURE_TYPE_VREG";
        names[0xB1] = "SIGNATURE_TYPE_NISBLOB";
        names[0xB2] = "SIGNATURE_TYPE_VFILEEX";
        names[0xB3] = "SIGNATURE_TYPE_SIGTREE_BM";
        names[0xB4] = "SIGNATURE_TYPE_VBFOP";
        names[0xB5] = "SIGNATURE_TYPE_VDLL_META";
        names[0xB6] = "SIGNATURE_TYPE_TUNNEL_ARM";
        names[0xB7] = "SIGNATURE_TYPE_THREAD_ARM";
        names[0xB8] = "SIGNATURE_TYPE_PCODEVALIDATOR";
        names[0xBA] = "SIGNATURE_TYPE_MSILFOP";
        names[0xBB] = "SIGNATURE_TYPE_KPAT";
        names[0xBC] = "SIGNATURE_TYPE_KPATEX";
        names[0xBD] = "SIGNATURE_TYPE_LUASTANDALONE";
        names[0xBE] = "SIGNATURE_TYPE_DEXHSTR_EXT";
        names[0xBF] = "SIGNATURE_TYPE_JAVAHSTR_EXT";
        names[0xC0] = "SIGNATURE_TYPE_MAGICCODE";
        names[0xC1] = "SIGNATURE_TYPE_CLEANSTORE_RULE";
        names[0xC2] = "SIGNATURE_TYPE_VDLL_CHECKSUM";
        names[0xC3] = "SIGNATURE_TYPE_THREAT_UPDATE_STATUS";
        names[0xC4] = "SIGNATURE_TYPE_VDLL_MSIL";
        names[0xC5] = "SIGNATURE_TYPE_ARHSTR_EXT";
        names[0xC6] = "SIGNATURE_TYPE_MSILFOPEX";
        names[0xC7] = "SIGNATURE_TYPE_VBFOPEX";
        names[0xC8] = "SIGNATURE_TYPE_FOP64";
        names[0xC9] = "SIGNATURE_TYPE_FOPEX64";
        names[0xCA] = "SIGNATURE_TYPE_JSINIT";
        names[0xCB] = "SIGNATURE_TYPE_PESTATICEX";
        names[0xCC] = "SIGNATURE_TYPE_KCRCEX";
        names[0xCD] = "SIGNATURE_TYPE_FTRIE_POS";
        names[0xCE] = "SIGNATURE_TYPE_NID64";
        names[0xCF] = "SIGNATURE_TYPE_MACRO_PCODE64";
        names[0xD0] = "SIGNATURE_TYPE_BRUTE";
        names[0xD1] = "SIGNATURE_TYPE_SWFHSTR_EXT";
        names[0xD2] = "SIGNATURE_TYPE_REWSIGS";
        names[0xD3] = "SIGNATURE_TYPE_AUTOITHSTR_EXT";
        names[0xD4] = "SIGNATURE_TYPE_INNOHSTR_EXT";
        names[0xD5] = "SIGNATURE_TYPE_CERT_STORE_ENTRY";
        names[0xD6] = "SIGNATURE_TYPE_EXPLICITRESOURCE";
        names[0xD7] = "SIGNATURE_TYPE_CMDHSTR_EXT";
        names[0xD8] = "SIGNATURE_TYPE_FASTPATH_TDN";
        names[0xD9] = "SIGNATURE_TYPE_EXPLICITRESOURCEHASH";
        names[0xDA] = "SIGNATURE_TYPE_FASTPATH_SDN_EX";
        names[0xDB] = "SIGNATURE_TYPE_BLOOM_FILTER";
        names[0xDC] = "SIGNATURE_TYPE_RESEARCH_TAG";
        names[0xDE] = "SIGNATURE_TYPE_ENVELOPE";
        names[0xDF] = "SIGNATURE_TYPE_REMOVAL_POLICY64";
        names[0xE0] = "SIGNATURE_TYPE_REMOVAL_POLICY64_BY_NAME";
        names[0xE1] = "SIGNATURE_TYPE_VDLL_META_X64";
        names[0xE2] = "SIGNATURE_TYPE_VDLL_META_ARM";
        names[0xE3] = "SIGNATURE_TYPE_VDLL_META_MSIL";
        names[0xE4] = "SIGNATURE_TYPE_MDBHSTR_EXT";
        names[0xE5] = "SIGNATURE_TYPE_SNIDEX";
        names[0xE6] = "SIGNATURE_TYPE_SNIDEX2";
        names[0xE7] = "SIGNATURE_TYPE_AAGGREGATOREX";
        names[0xE8] = "SIGNATURE_TYPE_PUA_APPMAP";
        names[0xE9] = "SIGNATURE_TYPE_PROPERTY_BAG";
        names[0xEA] = "SIGNATURE_TYPE_DMGHSTR_EXT";
        names[0xEB] = "SIGNATURE_TYPE_DATABASE_CATALOG";
        names[0xEC] = "SIGNATURE_TYPE_DATABASE_CERT2";
        names[0xED] = "SIGNATURE_TYPE_BM_ENV_VAR_MAP";

        return names;
    }
}
