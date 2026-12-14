using System;
namespace X5Compat {
    // Bounded parser for one SDP attribute record. Only attribute 0x0001 (ServiceClassIDList) is evidence.
    internal static class SdpRecord {
        struct Element { internal int Type, Start, End; }
        static bool Read(byte[] b,ref int p,int limit,out Element e) {
            e=new Element(); if(p>=limit || limit>b.Length)return false;
            int h=b[p++], type=h>>3, size=h&7; long len;
            if((type==6||type==7||type==4||type==8)&&size<5)return false;
            if(type==3&&size!=1&&size!=2&&size!=4)return false;
            if((type==1||type==2)&&size>4)return false;
            if(type==5&&size!=0)return false;
            if(type>8)return false;
            if(type==0) { if(size!=0)return false; len=0; }
            else if(size<=4)len=1L<<size;
            else { int bytes=1<<(size-5); if(bytes>limit-p)return false; len=0; for(int i=0;i<bytes;i++)len=(len<<8)|b[p++]; }
            if(len>limit-p)return false; e=new Element { Type=type,Start=p,End=p+(int)len };p=e.End;return true;
        }
        static bool Uuid(byte[] b,Element e,Guid service) {
            if(e.Type!=3)return false; int n=e.End-e.Start; if(n!=2&&n!=4&&n!=16)return false;
            string hex=BitConverter.ToString(b,e.Start,n).Replace("-","");
            string full=n==16?hex:(n==2?"0000":"")+hex+"00001000800000805F9B34FB";
            return String.Equals(full,service.ToString("N"),StringComparison.OrdinalIgnoreCase);
        }
        internal static bool HasServiceClass(byte[] b,Guid service) {
            if(b==null||b.Length==0||b.Length>262144)return false; int p=0; Element root;
            if(!Read(b,ref p,b.Length,out root)||root.Type!=6||p!=b.Length)return false;
            p=root.Start; bool seen=false,found=false;
            while(p<root.End) { Element id,val;
                if(!Read(b,ref p,root.End,out id)||id.Type!=1||id.End-id.Start!=2||!Read(b,ref p,root.End,out val))return false;
                if(b[id.Start]!=0||b[id.Start+1]!=1)continue;
                if(seen||val.Type!=6)return false; seen=true; int q=val.Start;
                while(q<val.End) { Element u; if(!Read(b,ref q,val.End,out u)||u.Type!=3||(u.End-u.Start!=2&&u.End-u.Start!=4&&u.End-u.Start!=16))return false; if(Uuid(b,u,service))found=true; }
            } return seen&&found;
        }
    }
}
