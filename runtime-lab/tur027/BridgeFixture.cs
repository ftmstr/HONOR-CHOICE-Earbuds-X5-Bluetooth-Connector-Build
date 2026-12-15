using System;
namespace X5Compat {
    // Inert process-boundary adapter. No production path or device calls.
    internal static class BridgeFixture {
        static int Hex(char c) { return c>='0'&&c<='9'?c-'0':c>='A'&&c<='F'?c-'A'+10:-1; }
        internal static string ClassifyFrame(string frame) {
            if(frame==null||frame.Length>2080)return "FRAME_INVALID_HOLD";
            string[] fields=frame.Split('|');
            if(fields.Length!=3||fields[0]!="X5JBR1")return "FRAME_INVALID_HOLD";
            string status=fields[1], hex=fields[2];
            if(status=="LEGACY_UNPARSED_HOLD") {
                if(hex.Length==0||hex.Length>2048||hex.Length%2!=0)return "FRAME_INVALID_HOLD";
                byte[] bytes=new byte[hex.Length/2];
                for(int i=0;i<bytes.Length;i++) { int hi=Hex(hex[i*2]),lo=Hex(hex[i*2+1]); if(hi<0||lo<0)return "FRAME_INVALID_HOLD";bytes[i]=(byte)((hi<<4)|lo); }
                if(bytes.Length>=4&&bytes[0]==88&&bytes[1]==53&&bytes[2]==74&&bytes[3]==49)return "FRAME_INVALID_HOLD";
                return Journal.ClassifyLegacySnapshot(bytes);
            }
            if(hex.Length!=0)return "FRAME_INVALID_HOLD";
            switch(status) {
                case "ABSENT_HOLD": case "EMPTY_HOLD": case "BINARY_PENDING_HOLD":
                case "BINARY_OBSERVED_HOLD": case "BINARY_INVALID_HOLD": case "UNQUALIFIED_HOLD":return status;
                default:return "FRAME_INVALID_HOLD";
            }
        }
        static int Main(string[] args) {
            if(args.Length!=1)return 2;
            Console.WriteLine(ClassifyFrame(args[0]));return 0;
        }
    }
}
