using System.Text;
using SysScanner.Api.Models;
using SysScanner.Api.Section;

namespace SysScanner.Api.Section
{
    public class SectionInfo
    {
        public string Name { get; set; } = "";
        public uint VirtualSize { get; set; }
        public uint VirtualAddress { get; set; }
        public uint SizeOfRawData { get; set; }
        public uint PointerToRawData { get; set; }

        public uint Characteristics = 0;

        public bool IsExecutable => (Characteristics & 0x20000000) != 0;
        public bool IsReadable => (Characteristics & 0x40000000) != 0;
        public bool IsWritable => (Characteristics & 0x80000000) != 0;

    }

}

namespace SysScanner.Api.Models
{
    public class PeInfo
    {
        public string Machine { get; set; } = "Unknown";
        public ushort SectionsCount { get; set; }
        public DateTime CompilationTime { get; set; }
        public int SizeOfOptionalHeader { get; set; } = 0;
        public List<SectionInfo> Sections { get; set; } = new();
        public string Characteristics { get; set; } = "";
        public uint EntryPoint { get; set; }
        public uint NumberOfRvaAndSizes { get; set; }
        public List<DataDirectory> DataDirectories { get; set; } = new();

    }
    public class DataDirectory
    {
        public uint VirtualAddress { get; set; }
        public uint SizeOfData { get; set; }
    }
}


namespace SysScanner.Api.Services
{
    public class PeParserService
    {
        public Task<PeInfo?> ParsePeFileAsync(Stream fileStream)
        {
            var info = new PeInfo();
            using var reader = new BinaryReader(fileStream);
            if (!reader.BaseStream.CanSeek)
            {
                return Task.FromResult<PeInfo?>(null);
            }

            reader.BaseStream.Position = 0;
            if (reader.ReadUInt16() != 0x5A4D)
            {
                return Task.FromResult<PeInfo?>(null);
            }

            reader.BaseStream.Position = 0x3C;
            var ntHeaderOffset = reader.ReadUInt32();
            reader.BaseStream.Position = ntHeaderOffset;
            if (reader.ReadUInt32() != 0x00004550)
            {
                return Task.FromResult<PeInfo?>(null);
            }

            ushort machineCode = reader.ReadUInt16();
            info.Machine = machineCode switch
            {
                0x014c => "x86",
                0x8664 => "x64",
                _ => $"Unknown (0x{machineCode:X})"
            };
            info.SectionsCount = reader.ReadUInt16();
            uint timestamp = reader.ReadUInt32();
            info.CompilationTime = DateTimeOffset.FromUnixTimeSeconds(timestamp).UtcDateTime;
            reader.BaseStream.Position += 8;
            info.SizeOfOptionalHeader = reader.ReadUInt16();
            info.Characteristics = $"0x{reader.ReadUInt16():X4}";

            var optionalHeaderStart = reader.BaseStream.Position;
            reader.BaseStream.Position = optionalHeaderStart;
            ushort optionalMagic = reader.ReadUInt16();

            // AddressOfEntryPoint offset is 16 for both PE32 and PE32+
            reader.BaseStream.Position = optionalHeaderStart + 16;
            info.EntryPoint = reader.ReadUInt32();

            // NumberOfRvaAndSizes offset differs between PE32 and PE32+
            long numberOfRvaAndSizesOffset = optionalHeaderStart + (optionalMagic == 0x20B ? 108 : 92);
            reader.BaseStream.Position = numberOfRvaAndSizesOffset;
            info.NumberOfRvaAndSizes = reader.ReadUInt32();

            uint directoriesToRead = Math.Min(info.NumberOfRvaAndSizes, 16);

            for (int i = 0; i < directoriesToRead; i++)
            {
                var currentDataDirectory = new DataDirectory()
                {
                    VirtualAddress = reader.ReadUInt32(),
                    SizeOfData = reader.ReadUInt32(),
                };
                info.DataDirectories.Add(currentDataDirectory);
            }

            long sectionTableOffset = ntHeaderOffset + 4 + 20 + info.SizeOfOptionalHeader;
            reader.BaseStream.Position = sectionTableOffset;

            for (int i = 0; i < info.SectionsCount; i++)
            {
                var currentSection = new SectionInfo()
                {
                    Name = Encoding.ASCII.GetString(reader.ReadBytes(8)).TrimEnd('\0'),
                    VirtualSize = reader.ReadUInt32(),
                    VirtualAddress = reader.ReadUInt32(),
                    SizeOfRawData = reader.ReadUInt32(),
                    PointerToRawData = reader.ReadUInt32(),
                };
                reader.BaseStream.Seek(12, SeekOrigin.Current);
                currentSection.Characteristics = reader.ReadUInt32();
                info.Sections.Add(currentSection);
            }

            return Task.FromResult<PeInfo?>(info);
        }
    }
}