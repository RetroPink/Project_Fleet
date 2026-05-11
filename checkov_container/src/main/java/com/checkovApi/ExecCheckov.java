package com.checkovApi;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.io.File;
import java.io.IOException;

public class ExecCheckov {
    private String command(String com){
        try {
            ProcessBuilder pd = new ProcessBuilder(com.split(" "));
            pd.directory(new File("/tmp"));
            Process process = pd.start();
            BufferedReader reader = new BufferedReader(
                new InputStreamReader(process.getInputStream())
            );

            String line;
            String out = "";
            while ((line = reader.readLine()) != null) { 
                out += line + "\n";
                System.out.println(line); 
            }
            int exitCode = process.waitFor();
            if (exitCode == 0){
                return out;
            } else {
                return "exitCode " + String.valueOf(exitCode) + "\nCommand out:\n" + out;
            }
        } catch (IOException e) {
            return "Error IO: " + e.getMessage() + "\n";
        } catch (InterruptedException e) {
            return "Error process interrupted: " + e.getMessage() + "\n";
        }
    }

    public String version(){
        String out = command("checkov -v");
        return out;
    }

    public synchronized String scan(String fileName){
        String out = command("checkov -f " + fileName + " -o json --output-file-path " + fileName + ".json");
        if (!out.contains("Error ")){
            return fileName + ".json";
        }
        return "Error: somthing wrong\n" + out;
    }

    public synchronized String scanFile(String fileName){
        String out = command("python3 ./python_custom/docker_check.py " + fileName + " --output " + fileName + ".json");
        if (!out.contains("Error ")){
            return fileName + ".json";
        }
        return "Error: somthing wrong\n" + out;
    }
}
