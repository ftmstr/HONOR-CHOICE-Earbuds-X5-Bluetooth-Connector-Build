using System;
namespace X5Compat {
    // UI thread only. One worker attempt per explicit arm, no background service or persisted opt-in.
    internal sealed class AutoArm {
        ulong target; long armedAt,due;
        internal bool Armed { get { return target!=0; } }
        internal void Arm(ulong address,long now) { if(address==0||address>0xffffffffffffUL||now<0||now>long.MaxValue-60000)throw new ArgumentException("Arm"); target=address; armedAt=now; due=now+15000; }
        internal void Cancel() { target=0; }
        internal void Hint(long now) { if(Armed&&now>=armedAt&&now<armedAt+60000)due=Math.Min(due,Math.Max(armedAt+2000,now+2000)); }
        internal ulong Take(ulong selected,bool busy,long now) {
            if(!Armed)return 0;
            if(selected!=target||now<armedAt||now>=armedAt+60000){Cancel();return 0;}
            if(busy||now<due)return 0;
            ulong result=target;Cancel();return result;
        }
    }
}
