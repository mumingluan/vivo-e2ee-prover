package com.axuan.vivoe2eeprover;
import java.io.*;
import java.util.*;

public final class FindStorageResolverTest {
 static DexIndex copy(DexIndex source){DexIndex out=new DexIndex();out.methods.putAll(source.methods);out.parents.putAll(source.parents);return out;}
 static void reject(DexIndex index)throws Exception {
  try{RiskResolver.findStorage(index);}catch(IOException expected){return;}
  throw new AssertionError("Accepted missing/ambiguous storage contract");
 }
 public static void main(String[] args)throws Exception {
  File apk=new File(args[0]);DexIndex index=DexIndex.readApks(Collections.singletonList(apk));
  DexIndex.Ref getter=RiskResolver.findStorage(index);
  DexIndex renamed=RawCodeNames.renamed(DexIndex.readApks(Collections.singletonList(apk)));
  DexIndex.Ref changed=RiskResolver.findStorage(renamed);
  if(!changed.owner.startsWith("Lchanged/")||changed.name.equals(getter.name))throw new AssertionError("Private names unchanged");
  DexIndex missing=copy(index);missing.methods.remove(getter.key());reject(missing);
  DexIndex duplicate=copy(index);duplicate.methods.put("duplicate-getter",index.get(getter));reject(duplicate);
  for(String path:Arrays.asList("/sys/ufs/ufsid","/sys/block/mmcblk0/device/cid")) {
   DexIndex partial=copy(index);
   for(DexIndex.MethodData method:index.methods.values())if(method.facts().strings.contains(path))partial.methods.remove(method.ref.key());
   reject(partial);
  }
  System.out.println("PASS "+apk.getName()+": "+getter+"; private renaming, missing, ambiguous and missing storage sources");
 }
}
