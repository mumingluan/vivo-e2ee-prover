package com.axuan.vivoe2eeprover;

import android.content.Context;
import android.os.Build;
import java.io.File;
import java.io.FileOutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.StandardCopyOption;
import org.json.JSONObject;

/** Private, change-only diagnostics. No requests, identifiers, or polling. */
final class RuntimeStatus {
 private final File file;
 private final JSONObject state=new JSONObject();
 RuntimeStatus(Context context) {
  file=new File(context.getFilesDir(),"vivo-e2ee-prover-status.json");
  try {state.put("schema",1);state.put("sdk",Build.VERSION.SDK_INT);}catch(Exception ignored){}
 }
 synchronized void update(String key,Object value) {
  if(value.equals(state.opt(key)))return;
  try {
   state.put(key,value);state.put("updatedAt",System.currentTimeMillis());
   File temp=new File(file.getParentFile(),file.getName()+".tmp");
   try(FileOutputStream out=new FileOutputStream(temp)) {
    out.write(state.toString().getBytes(StandardCharsets.UTF_8));
   }
   Files.move(temp.toPath(),file.toPath(),StandardCopyOption.REPLACE_EXISTING,StandardCopyOption.ATOMIC_MOVE);
  }catch(Exception ignored){}
 }
}
